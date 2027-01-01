use proc_macro2::TokenStream;
use quote::quote;
use syn::spanned::Spanned;
use syn::{DeriveInput, Expr, Fields, Ident, LitStr, Path, Type};

use crate::{has_generic_wrapper, is_ident_type};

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

#[derive(Default)]
enum FieldMode {
    #[default]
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

#[derive(Default)]
struct FieldOpts {
    rename: Option<String>,
    mode: FieldMode,
    mode_span: Option<proc_macro2::Span>,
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
    for attr in attrs.iter().filter(|a| a.path().is_ident("query")) {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("decode_only") {
                opts.decode_only = true;
                Ok(())
            } else if meta.path.is_ident("rename_all") {
                let lit: LitStr = meta.value()?.parse()?;
                if lit.value() == "camelCase" {
                    opts.camel_case = true;
                    Ok(())
                } else {
                    Err(syn::Error::new_spanned(
                        lit,
                        "unsupported rename_all value (expected camelCase)",
                    ))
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
    for attr in attrs.iter().filter(|a| a.path().is_ident("query")) {
        attr.parse_nested_meta(|meta| {
            let span = meta.path.span();

            if meta.path.is_ident("rename") {
                opts.rename = Some(meta.value()?.parse::<LitStr>()?.value());
                Ok(())
            } else if meta.path.is_ident("default") {
                opts.set_mode(FieldMode::Default, span)
            } else if meta.path.is_ident("opt_limit") {
                opts.set_mode(FieldMode::OptLimit, span)
            } else if meta.path.is_ident("limit") {
                let (mut default, mut max, mut strict) = (None, None, false);
                meta.parse_nested_meta(|n| {
                    if n.path.is_ident("default") {
                        default = Some(n.value()?.parse::<Expr>()?);
                    } else if n.path.is_ident("max") {
                        max = Some(n.value()?.parse::<Expr>()?);
                    } else if n.path.is_ident("strict") {
                        strict = true;
                    } else {
                        return Err(n.error("unknown limit option (expected default, max, strict)"));
                    }

                    Ok(())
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
                let (mut non_empty, mut max) = (false, None);
                if meta.input.peek(syn::token::Paren) {
                    meta.parse_nested_meta(|n| {
                        if n.path.is_ident("non_empty") {
                            non_empty = true;
                        } else if n.path.is_ident("max") {
                            max = Some(Box::new(n.value()?.parse::<Expr>()?));
                        } else {
                            return Err(n.error("unknown csv option (expected non_empty or max)"));
                        }

                        Ok(())
                    })?;
                }

                opts.set_mode(FieldMode::Csv { non_empty, max }, span)
            } else if meta.path.is_ident("parse") {
                let path: Path = meta.value()?.parse::<LitStr>()?.parse()?;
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
    let p = quote! { ::prusik_protocol::xrpc::__private };

    match mode {
        FieldMode::Default => {
            if has_generic_wrapper(ty, "Option") {
                return Err(syn::Error::new_spanned(
                    ty,
                    "Option<T> fields already default to None; remove #[query(default)]",
                ));
            }

            if is_ident_type(ty, "bool") {
                Ok(quote! { let #ident: bool = #p::decode_default_bool(pairs, #key); })
            } else {
                Ok(quote! { let #ident: #ty = #p::decode_default(pairs, #key)?; })
            }
        }

        FieldMode::Limit {
            default,
            max,
            strict,
        } => Ok(
            quote! { let #ident: #ty = #p::decode_limit(pairs, #key, #default, #max, #strict)?; },
        ),

        FieldMode::OptLimit => {
            if !has_generic_wrapper(ty, "Option") {
                return Err(syn::Error::new_spanned(
                    ty,
                    "#[query(opt_limit)] requires an Option<T> field",
                ));
            }

            Ok(quote! { let #ident: #ty = #p::decode_opt_limit(pairs, #key)?; })
        }

        FieldMode::Csv { non_empty, max } => {
            if !has_generic_wrapper(ty, "Vec") {
                return Err(syn::Error::new_spanned(
                    ty,
                    "#[query(csv)] requires a Vec<T> field",
                ));
            }

            let max_arg = match max {
                Some(expr) => quote! { ::core::option::Option::Some(#expr) },
                None => quote! { ::core::option::Option::None },
            };
            Ok(quote! { let #ident: #ty = #p::decode_csv(pairs, #key, #non_empty, #max_arg)?; })
        }

        FieldMode::Parse(fn_path) => Ok(quote! {
            let #ident: #ty = (#fn_path)(#p::first_param(pairs, #key))
                .map_err(::core::convert::Into::<#p::WireError>::into)?;
        }),

        FieldMode::Standard if has_generic_wrapper(ty, "Option") => {
            Ok(quote! { let #ident: #ty = #p::decode_optional(pairs, #key)?; })
        }
        FieldMode::Standard => Ok(quote! { let #ident: #ty = #p::decode_required(pairs, #key)?; }),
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

    let p = quote! { ::prusik_protocol::xrpc::__private };

    if has_generic_wrapper(ty, "Option") {
        Ok(quote! {
            if let ::core::option::Option::Some(val) = &self.#ident {
                #p::append_query_param(ser, #key, val);
            }
        })
    } else {
        Ok(quote! { #p::append_query_param(ser, #key, &self.#ident); })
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
    let (mut decode_stmts, mut encode_stmts, mut field_idents) =
        (Vec::new(), Vec::new(), Vec::new());

    match &data_struct.fields {
        Fields::Named(fields) => {
            for field in &fields.named {
                let Some(ident) = &field.ident else { continue };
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

    let pairs_binding = if field_idents.is_empty() {
        quote! { _pairs }
    } else {
        quote! { pairs }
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
        let ser_binding = if field_idents.is_empty() {
            quote! { _ser }
        } else {
            quote! { ser }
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
    fn rejects_invalid_targets_and_conflicting_or_mistyped_attributes() {
        for bad in [
            quote! { enum Bad { A } },
            quote! { struct Tuple(String); },
            quote! { #[query(decode_only)] struct C { #[query(default, opt_limit)] a: Option<u32> } },
            quote! { struct E { #[query(csv)] a: Vec<String> } },
            quote! { #[query(decode_only)] struct C { #[query(csv)] a: String } },
            quote! { #[query(decode_only)] struct C { #[query(opt_limit)] limit: usize } },
            quote! { #[query(decode_only)] struct C { #[query(default)] a: Option<String> } },
        ] {
            assert!(expand(bad).is_err());
        }
    }
}
