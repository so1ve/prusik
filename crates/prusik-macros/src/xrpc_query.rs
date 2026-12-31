use proc_macro2::TokenStream;
use quote::quote;
use syn::spanned::Spanned;
use syn::{DeriveInput, Expr, Fields, Ident, LitStr, Path, Type};

use crate::{extract_generic_inner, is_ident_type};

fn field_wire_name(ident: &Ident, camel_case: bool) -> String {
    let raw = ident.to_string();
    let name = raw.strip_prefix("r#").unwrap_or(&raw);
    if !camel_case {
        return name.to_owned();
    }
    let mut out = String::with_capacity(name.len());
    let mut upper_next = false;
    for ch in name.chars() {
        if ch == '_' {
            upper_next = !out.is_empty();
        } else if upper_next {
            out.extend(ch.to_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

#[derive(Default)]
struct ContainerOpts {
    decode_only: bool,
    camel_case: bool,
}

enum FieldMode {
    Standard,
    Default,
    Limit {
        default: Box<Expr>,
        max: Box<Expr>,
        strict: bool,
    },
    OptLimit,
    Csv {
        non_empty: bool,
        max: Option<Box<Expr>>,
    },
    Parse(Box<Path>),
}

struct FieldOpts {
    rename: Option<String>,
    mode: FieldMode,
    mode_span: Option<proc_macro2::Span>,
}

impl Default for FieldOpts {
    fn default() -> Self {
        Self {
            rename: None,
            mode: FieldMode::Standard,
            mode_span: None,
        }
    }
}

impl FieldOpts {
    fn set_mode(&mut self, mode: FieldMode, span: proc_macro2::Span) -> syn::Result<()> {
        if self.mode_span.is_some() {
            return Err(syn::Error::new(
                span,
                "conflicting #[query(...)] field attributes",
            ));
        }
        self.mode = mode;
        self.mode_span = Some(span);
        Ok(())
    }
}

fn parse_container_opts(attrs: &[syn::Attribute]) -> syn::Result<ContainerOpts> {
    let mut opts = ContainerOpts::default();
    for attr in attrs {
        if !attr.path().is_ident("query") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("decode_only") {
                opts.decode_only = true;
                Ok(())
            } else if meta.path.is_ident("rename_all") {
                let lit: LitStr = meta.value()?.parse()?;
                match lit.value().as_str() {
                    "camelCase" => {
                        opts.camel_case = true;
                        Ok(())
                    }
                    other => Err(syn::Error::new_spanned(
                        lit,
                        format!("unsupported rename_all value `{other}` (expected camelCase)"),
                    )),
                }
            } else {
                Err(meta.error("unknown #[query(...)] container attribute"))
            }
        })?;
    }

    Ok(opts)
}

fn parse_field_opts(attrs: &[syn::Attribute]) -> syn::Result<FieldOpts> {
    let mut opts = FieldOpts::default();
    for attr in attrs {
        if !attr.path().is_ident("query") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            let span = meta.path.span();
            if meta.path.is_ident("rename") {
                let lit: LitStr = meta.value()?.parse()?;
                opts.rename = Some(lit.value());
                Ok(())
            } else if meta.path.is_ident("default") {
                opts.set_mode(FieldMode::Default, span)
            } else if meta.path.is_ident("opt_limit") {
                opts.set_mode(FieldMode::OptLimit, span)
            } else if meta.path.is_ident("limit") {
                let mut default: Option<Expr> = None;
                let mut max: Option<Expr> = None;
                let mut strict = false;
                meta.parse_nested_meta(|nested| {
                    if nested.path.is_ident("default") {
                        default = Some(nested.value()?.parse()?);
                        Ok(())
                    } else if nested.path.is_ident("max") {
                        max = Some(nested.value()?.parse()?);
                        Ok(())
                    } else if nested.path.is_ident("strict") {
                        strict = true;
                        Ok(())
                    } else {
                        Err(nested.error("unknown limit option (expected default, max, strict)"))
                    }
                })?;
                let default = default
                    .ok_or_else(|| syn::Error::new(span, "limit(...) requires `default = ...`"))?;
                let max =
                    max.ok_or_else(|| syn::Error::new(span, "limit(...) requires `max = ...`"))?;
                opts.set_mode(
                    FieldMode::Limit {
                        default: Box::new(default),
                        max: Box::new(max),
                        strict,
                    },
                    span,
                )
            } else if meta.path.is_ident("csv") {
                let mut non_empty = false;
                let mut max: Option<Box<Expr>> = None;
                if meta.input.peek(syn::token::Paren) {
                    meta.parse_nested_meta(|nested| {
                        if nested.path.is_ident("non_empty") {
                            non_empty = true;
                            Ok(())
                        } else if nested.path.is_ident("max") {
                            max = Some(Box::new(nested.value()?.parse()?));
                            Ok(())
                        } else {
                            Err(nested.error("unknown csv option (expected non_empty or max)"))
                        }
                    })?;
                }
                opts.set_mode(FieldMode::Csv { non_empty, max }, span)
            } else if meta.path.is_ident("parse") {
                let lit: LitStr = meta.value()?.parse()?;
                let path: Path = lit.parse()?;
                opts.set_mode(FieldMode::Parse(Box::new(path)), span)
            } else {
                Err(meta.error("unknown #[query(...)] field attribute"))
            }
        })?;
    }

    Ok(opts)
}

fn generate_decode_field(
    ident: &Ident,
    ty: &Type,
    key: &str,
    mode: &FieldMode,
) -> syn::Result<TokenStream> {
    let priv_mod = quote! { ::prusik_protocol::xrpc::__private };

    match mode {
        FieldMode::Default => {
            if extract_generic_inner(ty, "Option").is_some() {
                return Err(syn::Error::new_spanned(
                    ty,
                    "Option<T> fields already default to None; remove #[query(default)]",
                ));
            }
            if is_ident_type(ty, "bool") {
                Ok(quote! {
                    let #ident: bool = #priv_mod::decode_default_bool(pairs, #key);
                })
            } else {
                Ok(quote! {
                    let #ident: #ty = #priv_mod::decode_default(pairs, #key)?;
                })
            }
        }
        FieldMode::Limit {
            default,
            max,
            strict,
        } => Ok(quote! {
            let #ident: #ty = #priv_mod::decode_limit(pairs, #key, #default, #max, #strict)?;
        }),
        FieldMode::OptLimit => {
            if extract_generic_inner(ty, "Option").is_none() {
                return Err(syn::Error::new_spanned(
                    ty,
                    "#[query(opt_limit)] requires an Option<T> field",
                ));
            }
            Ok(quote! {
                let #ident: #ty = #priv_mod::decode_opt_limit(pairs, #key)?;
            })
        }
        FieldMode::Csv { non_empty, max } => {
            if extract_generic_inner(ty, "Vec").is_none() {
                return Err(syn::Error::new_spanned(
                    ty,
                    "#[query(csv)] requires a Vec<T> field",
                ));
            }
            let max_arg = match max {
                Some(expr) => quote! { ::core::option::Option::Some(#expr) },
                None => quote! { ::core::option::Option::None },
            };
            Ok(quote! {
                let #ident: #ty = #priv_mod::decode_csv(pairs, #key, #non_empty, #max_arg)?;
            })
        }
        FieldMode::Parse(fn_path) => Ok(quote! {
            let #ident: #ty = (#fn_path)(#priv_mod::first_param(pairs, #key))
                .map_err(::core::convert::Into::<#priv_mod::WireError>::into)?;
        }),
        FieldMode::Standard => {
            if extract_generic_inner(ty, "Option").is_some() {
                Ok(quote! {
                    let #ident: #ty = #priv_mod::decode_optional(pairs, #key)?;
                })
            } else {
                Ok(quote! {
                    let #ident: #ty = #priv_mod::decode_required(pairs, #key)?;
                })
            }
        }
    }
}

fn generate_encode_field(
    ident: &Ident,
    ty: &Type,
    key: &str,
    opts: &FieldOpts,
) -> syn::Result<TokenStream> {
    if !matches!(opts.mode, FieldMode::Standard) {
        return Err(syn::Error::new(
            opts.mode_span.unwrap_or_else(|| ident.span()),
            "decode-only #[query(...)] field attribute requires #[query(decode_only)] on the struct",
        ));
    }

    let priv_mod = quote! { ::prusik_protocol::xrpc::__private };
    if extract_generic_inner(ty, "Option").is_some() {
        Ok(quote! {
            if let ::core::option::Option::Some(val) = &self.#ident {
                #priv_mod::append_query_param(ser, #key, val);
            }
        })
    } else {
        Ok(quote! {
            #priv_mod::append_query_param(ser, #key, &self.#ident);
        })
    }
}

pub fn expand(input: TokenStream) -> syn::Result<TokenStream> {
    let input: DeriveInput = syn::parse2(input)?;
    let container = parse_container_opts(&input.attrs)?;

    let syn::Data::Struct(data_struct) = &input.data else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "XrpcQuery can only be derived for structs",
        ));
    };

    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let struct_ident = &input.ident;

    let mut decode_stmts = Vec::new();
    let mut encode_stmts = Vec::new();
    let mut field_idents = Vec::new();

    match &data_struct.fields {
        Fields::Named(fields) => {
            for field in &fields.named {
                let Some(ident) = &field.ident else {
                    continue;
                };
                let opts = parse_field_opts(&field.attrs)?;
                let key = opts
                    .rename
                    .clone()
                    .unwrap_or_else(|| field_wire_name(ident, container.camel_case));
                decode_stmts.push(generate_decode_field(ident, &field.ty, &key, &opts.mode)?);
                if !container.decode_only {
                    encode_stmts.push(generate_encode_field(ident, &field.ty, &key, &opts)?);
                }
                field_idents.push(ident);
            }
        }
        Fields::Unit => {}
        Fields::Unnamed(fields) => {
            return Err(syn::Error::new_spanned(
                fields,
                "XrpcQuery cannot be derived for tuple structs",
            ));
        }
    }

    let construct = match &data_struct.fields {
        Fields::Named(_) => quote! { Self { #(#field_idents),* } },
        Fields::Unit => quote! { Self },
        Fields::Unnamed(_) => unreachable!(),
    };

    let has_fields = !field_idents.is_empty();
    let pairs_binding = if has_fields {
        quote! { pairs }
    } else {
        quote! { _pairs }
    };
    let decode_impl = quote! {
        impl #impl_generics ::prusik_protocol::xrpc::DecodeQuery for #struct_ident #ty_generics #where_clause {
            fn decode_query(
                #pairs_binding: &[(::std::string::String, ::std::string::String)],
            ) -> ::core::result::Result<Self, ::prusik_protocol::xrpc::__private::WireError> {
                #(#decode_stmts)*
                ::core::result::Result::Ok(#construct)
            }
        }
    };

    let encode_impl = if container.decode_only {
        quote! {}
    } else {
        let ser_binding = if has_fields {
            quote! { ser }
        } else {
            quote! { _ser }
        };
        quote! {
            impl #impl_generics ::prusik_protocol::xrpc::EncodeQuery for #struct_ident #ty_generics #where_clause {
                fn encode_query(
                    &self,
                    #ser_binding: &mut ::prusik_protocol::xrpc::__private::url::form_urlencoded::Serializer<'_, ::std::string::String>,
                ) {
                    #(#encode_stmts)*
                }
            }
        }
    };

    Ok(quote! {
        #decode_impl
        #encode_impl
    })
}

#[cfg(test)]
mod tests {
    use quote::quote;

    use super::expand;

    #[test]
    fn rejects_invalid_targets_dead_modes_and_conflicting_attributes() {
        assert!(expand(quote! { enum Bad { A } }).is_err());
        assert!(expand(quote! { struct Tuple(String); }).is_err());
        assert!(
            expand(quote! {
                #[query(encode_only)]
                struct EncodeOnly { a: String }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                #[query(decode_only, rename_all = "snake_case")]
                struct Snake { a: String }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                #[query(decode_only, rename_all = "kebab-case")]
                struct Kebab { a: String }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                #[query(decode_only)]
                struct SkipField {
                    #[query(skip)]
                    a: String,
                }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                #[query(decode_only)]
                struct Conflict {
                    #[query(default, opt_limit)]
                    a: Option<u32>,
                }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                struct EncodeWithCsv {
                    #[query(csv)]
                    a: Vec<String>,
                }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                #[query(decode_only)]
                struct BadCsv {
                    #[query(csv)]
                    a: String,
                }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                #[query(decode_only)]
                struct BadOptLimit {
                    #[query(opt_limit)]
                    limit: usize,
                }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                #[query(decode_only)]
                struct RedundantDefault {
                    #[query(default)]
                    a: Option<String>,
                }
            })
            .is_err()
        );
    }
}
