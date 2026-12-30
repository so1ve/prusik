use proc_macro2::TokenStream;
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::spanned::Spanned;
use syn::{DeriveInput, Expr, Fields, Ident, LitStr, Path, Token, Type};

use crate::{extract_generic_inner, is_ident_type};

#[derive(Clone, Copy, PartialEq, Eq)]
enum RenameRule {
    Exact,
    CamelCase,
    SnakeCase,
    KebabCase,
}

impl RenameRule {
    fn parse(lit: &LitStr) -> syn::Result<Self> {
        match lit.value().as_str() {
            "camelCase" => Ok(Self::CamelCase),
            "snake_case" => Ok(Self::SnakeCase),
            "kebab-case" => Ok(Self::KebabCase),
            other => Err(syn::Error::new_spanned(
                lit,
                format!(
                    "unsupported rename_all value `{other}` (expected camelCase, snake_case, or kebab-case)"
                ),
            )),
        }
    }

    fn apply(self, ident: &Ident) -> String {
        let raw = ident.to_string();
        let name = raw.strip_prefix("r#").unwrap_or(&raw);
        match self {
            Self::Exact | Self::SnakeCase => name.to_owned(),
            Self::KebabCase => name.replace('_', "-"),
            Self::CamelCase => {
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
        }
    }
}

#[derive(Default)]
struct ContainerOpts {
    decode_only: bool,
    encode_only: bool,
    rename_all: Option<RenameRule>,
}

enum FieldMode {
    Standard,
    Skip,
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

struct LimitArgs {
    default: Expr,
    max: Expr,
    strict: bool,
}

impl Parse for LimitArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut default: Option<Expr> = None;
        let mut max: Option<Expr> = None;
        let mut strict = false;

        while !input.is_empty() {
            let key: Ident = input.parse()?;
            match key.to_string().as_str() {
                "default" => {
                    input.parse::<Token![=]>()?;
                    default = Some(input.parse()?);
                }
                "max" => {
                    input.parse::<Token![=]>()?;
                    max = Some(input.parse()?);
                }
                "strict" => {
                    strict = true;
                }
                other => {
                    return Err(syn::Error::new_spanned(
                        key,
                        format!("unknown limit option `{other}` (expected default, max, strict)"),
                    ));
                }
            }
            if input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
            }
        }

        let default = default
            .ok_or_else(|| syn::Error::new(input.span(), "limit(...) requires `default = ...`"))?;
        let max =
            max.ok_or_else(|| syn::Error::new(input.span(), "limit(...) requires `max = ...`"))?;

        Ok(Self {
            default,
            max,
            strict,
        })
    }
}

struct CsvArgs {
    non_empty: bool,
    max: Option<Expr>,
}

impl Parse for CsvArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut non_empty = false;
        let mut max: Option<Expr> = None;

        while !input.is_empty() {
            let key: Ident = input.parse()?;
            match key.to_string().as_str() {
                "non_empty" => {
                    non_empty = true;
                }
                "max" => {
                    input.parse::<Token![=]>()?;
                    max = Some(input.parse()?);
                }
                other => {
                    return Err(syn::Error::new_spanned(
                        key,
                        format!("unknown csv option `{other}` (expected non_empty or max)"),
                    ));
                }
            }
            if input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
            }
        }

        Ok(Self { non_empty, max })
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
            } else if meta.path.is_ident("encode_only") {
                opts.encode_only = true;
                Ok(())
            } else if meta.path.is_ident("rename_all") {
                let lit: LitStr = meta.value()?.parse()?;
                opts.rename_all = Some(RenameRule::parse(&lit)?);
                Ok(())
            } else {
                Err(meta.error("unknown #[query(...)] container attribute"))
            }
        })?;
    }

    if opts.decode_only && opts.encode_only {
        return Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            "#[query(decode_only)] and #[query(encode_only)] cannot both be set",
        ));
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
            } else if meta.path.is_ident("skip") {
                opts.set_mode(FieldMode::Skip, span)
            } else if meta.path.is_ident("default") {
                opts.set_mode(FieldMode::Default, span)
            } else if meta.path.is_ident("opt_limit") {
                opts.set_mode(FieldMode::OptLimit, span)
            } else if meta.path.is_ident("limit") {
                let content;
                syn::parenthesized!(content in meta.input);
                let args: LimitArgs = content.parse()?;
                opts.set_mode(
                    FieldMode::Limit {
                        default: Box::new(args.default),
                        max: Box::new(args.max),
                        strict: args.strict,
                    },
                    span,
                )
            } else if meta.path.is_ident("csv") {
                let (non_empty, max) = if meta.input.peek(syn::token::Paren) {
                    let content;
                    syn::parenthesized!(content in meta.input);
                    let args: CsvArgs = content.parse()?;
                    (args.non_empty, args.max.map(Box::new))
                } else {
                    (false, None)
                };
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

fn escape_fmt_braces(s: &str) -> String {
    s.replace('{', "{{").replace('}', "}}")
}

fn generate_decode_field(
    ident: &Ident,
    ty: &Type,
    key: &str,
    mode: &FieldMode,
) -> syn::Result<TokenStream> {
    let priv_mod = quote! { ::prusik_protocol::xrpc::__private };
    let key_fmt = escape_fmt_braces(key);

    match mode {
        FieldMode::Skip => Ok(quote! {
            let #ident: #ty = ::core::default::Default::default();
        }),
        FieldMode::Default => {
            if extract_generic_inner(ty, "Option").is_some() {
                return Err(syn::Error::new_spanned(
                    ty,
                    "Option<T> fields already default to None; remove #[query(default)]",
                ));
            }
            if is_ident_type(ty, "bool") {
                Ok(quote! {
                    let #ident: bool = match #priv_mod::first_param(pairs, #key) {
                        ::core::option::Option::Some("true" | "1") => true,
                        _ => false,
                    };
                })
            } else if is_ident_type(ty, "String") {
                Ok(quote! {
                    let #ident: #ty = match #priv_mod::first_param(pairs, #key) {
                        ::core::option::Option::Some(raw) => ::std::borrow::ToOwned::to_owned(raw),
                        ::core::option::Option::None => ::std::string::String::new(),
                    };
                })
            } else {
                let invalid_fmt = format!("invalid {key_fmt} parameter: {{err}}");
                Ok(quote! {
                    let #ident: #ty = match #priv_mod::first_non_empty_param(pairs, #key) {
                        ::core::option::Option::None => ::core::default::Default::default(),
                        ::core::option::Option::Some(raw) => raw.parse::<#ty>().map_err(|err| {
                            #priv_mod::WireError::invalid_request(format!(#invalid_fmt))
                        })?,
                    };
                })
            }
        }
        FieldMode::Limit {
            default,
            max,
            strict,
        } => {
            let parse_err_msg = format!("{key} must be a positive integer");
            let body = if *strict {
                let range_fmt = format!("{key_fmt} must be between 1 and {{max}}");
                quote! {
                    let max: #ty = #max;
                    if parsed == 0 || parsed > max {
                        return ::core::result::Result::Err(
                            #priv_mod::WireError::invalid_request(format!(#range_fmt)),
                        );
                    }
                    parsed
                }
            } else {
                quote! {
                    let max: #ty = #max;
                    parsed.clamp(1, max)
                }
            };
            Ok(quote! {
                let #ident: #ty = match #priv_mod::first_non_empty_param(pairs, #key) {
                    ::core::option::Option::None => #default,
                    ::core::option::Option::Some(raw) => {
                        let parsed: #ty = raw.parse().map_err(|_| {
                            #priv_mod::WireError::invalid_request(#parse_err_msg)
                        })?;
                        #body
                    }
                };
            })
        }
        FieldMode::OptLimit => {
            let Some(inner) = extract_generic_inner(ty, "Option") else {
                return Err(syn::Error::new_spanned(
                    ty,
                    "#[query(opt_limit)] requires an Option<T> field",
                ));
            };
            let err_msg = format!("{key} must be an integer");
            Ok(quote! {
                let #ident: #ty = match #priv_mod::first_non_empty_param(pairs, #key) {
                    ::core::option::Option::None => ::core::option::Option::None,
                    ::core::option::Option::Some(raw) => ::core::option::Option::Some(
                        raw.parse::<#inner>().map_err(|_| {
                            #priv_mod::WireError::invalid_request(#err_msg)
                        })?,
                    ),
                };
            })
        }
        FieldMode::Csv { non_empty, max } => {
            let Some(elem_ty) = extract_generic_inner(ty, "Vec") else {
                return Err(syn::Error::new_spanned(
                    ty,
                    "#[query(csv)] requires a Vec<T> field",
                ));
            };
            let push_item = if is_ident_type(elem_ty, "String") {
                quote! { items.push(::std::borrow::ToOwned::to_owned(seg)); }
            } else {
                let invalid_fmt = format!("invalid {key_fmt}: {{seg}}");
                quote! {
                    let parsed = seg.parse::<#elem_ty>().map_err(|_| {
                        #priv_mod::WireError::invalid_request(format!(#invalid_fmt))
                    })?;
                    items.push(parsed);
                }
            };
            let non_empty_check = if *non_empty {
                let missing_msg = format!("missing {key} parameter");
                quote! {
                    if items.is_empty() {
                        return ::core::result::Result::Err(
                            #priv_mod::WireError::invalid_request(#missing_msg),
                        );
                    }
                }
            } else {
                quote! {}
            };
            let max_check = if let Some(max_expr) = max {
                let max_fmt = format!("requested {{len}} {key_fmt} exceeds limit {{max}}");
                quote! {
                    let max: usize = #max_expr;
                    let len = items.len();
                    if len > max {
                        return ::core::result::Result::Err(
                            #priv_mod::WireError::invalid_request(format!(#max_fmt)),
                        );
                    }
                }
            } else {
                quote! {}
            };
            Ok(quote! {
                let #ident: #ty = {
                    let mut items = ::std::vec::Vec::new();
                    for (k, v) in pairs {
                        if k != #key {
                            continue;
                        }
                        for part in v.split(',') {
                            let seg = part.trim();
                            if seg.is_empty() {
                                continue;
                            }
                            #push_item
                        }
                    }
                    #non_empty_check
                    #max_check
                    items
                };
            })
        }
        FieldMode::Parse(fn_path) => Ok(quote! {
            let #ident: #ty = (#fn_path)(#priv_mod::first_param(pairs, #key))
                .map_err(::core::convert::Into::<#priv_mod::WireError>::into)?;
        }),
        FieldMode::Standard => {
            if let Some(inner) = extract_generic_inner(ty, "Option") {
                if is_ident_type(inner, "String") {
                    Ok(quote! {
                        let #ident: #ty = #priv_mod::first_non_empty_param(pairs, #key)
                            .map(::std::borrow::ToOwned::to_owned);
                    })
                } else {
                    let invalid_fmt = format!("invalid {key_fmt} parameter: {{err}}");
                    Ok(quote! {
                        let #ident: #ty = match #priv_mod::first_non_empty_param(pairs, #key) {
                            ::core::option::Option::None => ::core::option::Option::None,
                            ::core::option::Option::Some(raw) => ::core::option::Option::Some(
                                raw.parse::<#inner>().map_err(|err| {
                                    #priv_mod::WireError::invalid_request(format!(#invalid_fmt))
                                })?,
                            ),
                        };
                    })
                }
            } else if is_ident_type(ty, "String") {
                let missing_msg = format!("missing {key} parameter");
                Ok(quote! {
                    let #ident: #ty = #priv_mod::first_non_empty_param(pairs, #key)
                        .ok_or_else(|| #priv_mod::WireError::invalid_request(#missing_msg))?
                        .to_owned();
                })
            } else {
                let missing_msg = format!("missing {key} parameter");
                let invalid_fmt = format!("invalid {key_fmt} parameter: {{err}}");
                Ok(quote! {
                    let #ident: #ty = #priv_mod::first_non_empty_param(pairs, #key)
                        .ok_or_else(|| #priv_mod::WireError::invalid_request(#missing_msg))?
                        .parse::<#ty>()
                        .map_err(|err| {
                            #priv_mod::WireError::invalid_request(format!(#invalid_fmt))
                        })?;
                })
            }
        }
    }
}

fn generate_encode_field(ident: &Ident, ty: &Type, key: &str, mode: &FieldMode) -> TokenStream {
    match mode {
        FieldMode::Skip => quote! {},
        FieldMode::Default => {
            if is_ident_type(ty, "bool") {
                quote! {
                    if self.#ident {
                        ser.append_pair(#key, "true");
                    }
                }
            } else if is_ident_type(ty, "String") {
                quote! {
                    if !self.#ident.is_empty() {
                        ser.append_pair(#key, &self.#ident);
                    }
                }
            } else {
                quote! {
                    ser.append_pair(#key, &::std::string::ToString::to_string(&self.#ident));
                }
            }
        }
        FieldMode::Limit { .. } => quote! {
            ser.append_pair(#key, &::std::string::ToString::to_string(&self.#ident));
        },
        FieldMode::OptLimit => quote! {
            if let ::core::option::Option::Some(val) = &self.#ident {
                ser.append_pair(#key, &::std::string::ToString::to_string(val));
            }
        },
        FieldMode::Csv { .. } => {
            if extract_generic_inner(ty, "Vec").is_some_and(|inner| is_ident_type(inner, "String"))
            {
                quote! {
                    if !self.#ident.is_empty() {
                        ser.append_pair(#key, &self.#ident.join(","));
                    }
                }
            } else {
                quote! {
                    if !self.#ident.is_empty() {
                        let joined = self
                            .#ident
                            .iter()
                            .map(::std::string::ToString::to_string)
                            .collect::<::std::vec::Vec<_>>()
                            .join(",");
                        ser.append_pair(#key, &joined);
                    }
                }
            }
        }
        FieldMode::Parse(_) | FieldMode::Standard => {
            if let Some(inner) = extract_generic_inner(ty, "Option") {
                if is_ident_type(inner, "String") {
                    quote! {
                        if let ::core::option::Option::Some(val) = &self.#ident {
                            ser.append_pair(#key, val);
                        }
                    }
                } else {
                    quote! {
                        if let ::core::option::Option::Some(val) = &self.#ident {
                            ser.append_pair(#key, &::std::string::ToString::to_string(val));
                        }
                    }
                }
            } else if is_ident_type(ty, "String") {
                quote! {
                    ser.append_pair(#key, &self.#ident);
                }
            } else {
                quote! {
                    ser.append_pair(#key, &::std::string::ToString::to_string(&self.#ident));
                }
            }
        }
    }
}

pub fn expand(input: TokenStream) -> syn::Result<TokenStream> {
    let input: DeriveInput = syn::parse2(input)?;
    let container = parse_container_opts(&input.attrs)?;
    let rename_rule = container.rename_all.unwrap_or(RenameRule::Exact);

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
    let mut uses_pairs = false;
    let mut uses_ser = false;

    match &data_struct.fields {
        Fields::Named(fields) => {
            for field in &fields.named {
                let Some(ident) = &field.ident else {
                    continue;
                };
                let opts = parse_field_opts(&field.attrs)?;
                let key = opts.rename.unwrap_or_else(|| rename_rule.apply(ident));
                if !matches!(opts.mode, FieldMode::Skip) {
                    uses_pairs = true;
                    uses_ser = true;
                }
                if !container.encode_only {
                    decode_stmts.push(generate_decode_field(ident, &field.ty, &key, &opts.mode)?);
                }
                if !container.decode_only {
                    encode_stmts.push(generate_encode_field(ident, &field.ty, &key, &opts.mode));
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

    let decode_impl = if container.encode_only {
        quote! {}
    } else {
        let pairs_binding = if uses_pairs {
            quote! { pairs }
        } else {
            quote! { _pairs }
        };
        quote! {
            impl #impl_generics ::prusik_protocol::xrpc::DecodeQuery for #struct_ident #ty_generics #where_clause {
                fn decode_query(
                    #pairs_binding: &[(::std::string::String, ::std::string::String)],
                ) -> ::core::result::Result<Self, ::prusik_protocol::xrpc::__private::WireError> {
                    #(#decode_stmts)*
                    ::core::result::Result::Ok(#construct)
                }
            }
        }
    };

    let encode_impl = if container.decode_only {
        quote! {}
    } else {
        let ser_binding = if uses_ser {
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
    fn rejects_invalid_targets_and_conflicting_attributes() {
        assert!(expand(quote! { enum Bad { A } }).is_err());
        assert!(expand(quote! { struct Tuple(String); }).is_err());
        assert!(
            expand(quote! {
                #[query(decode_only, encode_only)]
                struct Both { a: String }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                struct Conflict {
                    #[query(default, skip)]
                    a: String,
                }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                struct BadCsv {
                    #[query(csv)]
                    a: String,
                }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                struct BadOptLimit {
                    #[query(opt_limit)]
                    limit: usize,
                }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                struct RedundantDefault {
                    #[query(default)]
                    a: Option<String>,
                }
            })
            .is_err()
        );
    }
}
