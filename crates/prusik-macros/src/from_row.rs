use proc_macro2::TokenStream;
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::spanned::Spanned;
use syn::{DeriveInput, Fields, Ident, LitStr, Path, Token, Type};

use crate::{extract_generic_inner, is_ident_type};

struct ContainerOpts {
    krate: Path,
}

impl Default for ContainerOpts {
    fn default() -> Self {
        Self {
            krate: syn::parse_quote!(crate::storage::sqlite_util),
        }
    }
}

enum RowMode {
    Direct,
    Skip,
    FromStr,
    TryFrom(Box<Type>),
    Map {
        from: Box<Type>,
        with: Box<Path>,
    },
    Parse {
        from: Option<Box<Type>>,
        with: Box<Path>,
    },
    Bytes,
    BoolInt,
}

struct FieldOpts {
    mode: RowMode,
    mode_span: Option<proc_macro2::Span>,
}

impl Default for FieldOpts {
    fn default() -> Self {
        Self {
            mode: RowMode::Direct,
            mode_span: None,
        }
    }
}

impl FieldOpts {
    fn set_mode(&mut self, mode: RowMode, span: proc_macro2::Span) -> syn::Result<()> {
        if self.mode_span.is_some() {
            return Err(syn::Error::new(
                span,
                "conflicting #[row(...)] field attributes",
            ));
        }
        self.mode = mode;
        self.mode_span = Some(span);
        Ok(())
    }
}

struct FromWithArgs {
    from: Type,
    with: Path,
}

impl Parse for FromWithArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut from: Option<Type> = None;
        let mut with: Option<Path> = None;

        while !input.is_empty() {
            let key: Ident = input.parse()?;
            input.parse::<Token![=]>()?;
            let lit: LitStr = input.parse()?;
            match key.to_string().as_str() {
                "from" => from = Some(lit.parse()?),
                "with" => with = Some(lit.parse()?),
                other => {
                    return Err(syn::Error::new_spanned(
                        key,
                        format!("unknown option `{other}` (expected `from` and `with`)"),
                    ));
                }
            }
            if input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
            }
        }

        let from = from.ok_or_else(|| {
            syn::Error::new(input.span(), "expected `from = \"RawType\"` argument")
        })?;
        let with = with.ok_or_else(|| {
            syn::Error::new(input.span(), "expected `with = \"fn_path\"` argument")
        })?;

        Ok(Self { from, with })
    }
}

fn parse_container_opts(attrs: &[syn::Attribute]) -> syn::Result<ContainerOpts> {
    let mut opts = ContainerOpts::default();
    for attr in attrs {
        if !attr.path().is_ident("from_row") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("crate") {
                let lit: LitStr = meta.value()?.parse()?;
                opts.krate = lit.parse()?;
                Ok(())
            } else {
                Err(meta.error("unknown #[from_row(...)] attribute (expected `crate = \"...\"`)"))
            }
        })?;
    }

    Ok(opts)
}

fn parse_field_opts(attrs: &[syn::Attribute]) -> syn::Result<FieldOpts> {
    let mut opts = FieldOpts::default();
    for attr in attrs {
        if !attr.path().is_ident("row") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            let span = meta.path.span();
            if meta.path.is_ident("skip") || meta.path.is_ident("default") {
                opts.set_mode(RowMode::Skip, span)
            } else if meta.path.is_ident("from_str") {
                opts.set_mode(RowMode::FromStr, span)
            } else if meta.path.is_ident("bytes") {
                opts.set_mode(RowMode::Bytes, span)
            } else if meta.path.is_ident("bool_int") {
                opts.set_mode(RowMode::BoolInt, span)
            } else if meta.path.is_ident("try_from") {
                let lit: LitStr = meta.value()?.parse()?;
                let raw_ty: Type = lit.parse()?;
                opts.set_mode(RowMode::TryFrom(Box::new(raw_ty)), span)
            } else if meta.path.is_ident("map") {
                let content;
                syn::parenthesized!(content in meta.input);
                let args: FromWithArgs = content.parse()?;
                opts.set_mode(
                    RowMode::Map {
                        from: Box::new(args.from),
                        with: Box::new(args.with),
                    },
                    span,
                )
            } else if meta.path.is_ident("parse") {
                if meta.input.peek(syn::token::Paren) {
                    let content;
                    syn::parenthesized!(content in meta.input);
                    let args: FromWithArgs = content.parse()?;
                    opts.set_mode(
                        RowMode::Parse {
                            from: Some(Box::new(args.from)),
                            with: Box::new(args.with),
                        },
                        span,
                    )
                } else {
                    let lit: LitStr = meta.value()?.parse()?;
                    let path: Path = lit.parse()?;
                    opts.set_mode(
                        RowMode::Parse {
                            from: None,
                            with: Box::new(path),
                        },
                        span,
                    )
                }
            } else {
                Err(meta.error("unknown #[row(...)] field attribute"))
            }
        })?;
    }

    Ok(opts)
}

fn split_sql_source(from: &Type) -> (TokenStream, TokenStream) {
    if let Type::Reference(reference) = from
        && reference.mutability.is_none()
    {
        if is_ident_type(&reference.elem, "str") {
            return (quote! { ::std::string::String }, quote! { raw.as_str() });
        }
        if let Type::Slice(slice) = &*reference.elem
            && is_ident_type(&slice.elem, "u8")
        {
            return (quote! { ::std::vec::Vec<u8> }, quote! { raw.as_slice() });
        }
    }

    (quote! { #from }, quote! { raw })
}

fn generate_field_decode(
    ident: &Ident,
    ty: &Type,
    idx: usize,
    mode: &RowMode,
    krate: &Path,
) -> TokenStream {
    match mode {
        RowMode::Skip => quote! {
            let #ident: #ty = ::core::default::Default::default();
        },
        RowMode::Direct => quote! {
            let #ident: #ty = row.get(#idx).map_err(#krate::map_sql)?;
        },
        RowMode::FromStr => {
            if let Some(inner) = extract_generic_inner(ty, "Option") {
                quote! {
                    let #ident: #ty = match row
                        .get::<_, ::core::option::Option<::std::string::String>>(#idx)
                        .map_err(#krate::map_sql)?
                    {
                        ::core::option::Option::Some(raw) => ::core::option::Option::Some(
                            <#inner as ::core::str::FromStr>::from_str(&raw).map_err(|err| {
                                #krate::PortError::Corrupt(::std::string::ToString::to_string(&err))
                            })?,
                        ),
                        ::core::option::Option::None => ::core::option::Option::None,
                    };
                }
            } else {
                quote! {
                    let #ident: #ty = {
                        let raw: ::std::string::String = row.get(#idx).map_err(#krate::map_sql)?;
                        <#ty as ::core::str::FromStr>::from_str(&raw).map_err(|err| {
                            #krate::PortError::Corrupt(::std::string::ToString::to_string(&err))
                        })?
                    };
                }
            }
        }
        RowMode::TryFrom(raw_ty) => {
            if let Some(inner) = extract_generic_inner(ty, "Option") {
                quote! {
                    let #ident: #ty = match row
                        .get::<_, ::core::option::Option<#raw_ty>>(#idx)
                        .map_err(#krate::map_sql)?
                    {
                        ::core::option::Option::Some(raw) => ::core::option::Option::Some(
                            <#inner as ::core::convert::TryFrom<#raw_ty>>::try_from(raw).map_err(
                                |err| {
                                    #krate::PortError::Corrupt(::std::string::ToString::to_string(
                                        &err,
                                    ))
                                },
                            )?,
                        ),
                        ::core::option::Option::None => ::core::option::Option::None,
                    };
                }
            } else {
                quote! {
                    let #ident: #ty = {
                        let raw: #raw_ty = row.get(#idx).map_err(#krate::map_sql)?;
                        <#ty as ::core::convert::TryFrom<#raw_ty>>::try_from(raw).map_err(|err| {
                            #krate::PortError::Corrupt(::std::string::ToString::to_string(&err))
                        })?
                    };
                }
            }
        }
        RowMode::Map { from, with } => {
            let (sql_ty, arg) = split_sql_source(from);
            if extract_generic_inner(ty, "Option").is_some() {
                quote! {
                    let #ident: #ty = row
                        .get::<_, ::core::option::Option<#sql_ty>>(#idx)
                        .map_err(#krate::map_sql)?
                        .map(|raw| (#with)(#arg));
                }
            } else {
                quote! {
                    let #ident: #ty = {
                        let raw: #sql_ty = row.get(#idx).map_err(#krate::map_sql)?;
                        (#with)(#arg)
                    };
                }
            }
        }
        RowMode::Parse { from, with } => {
            let (sql_ty, arg) = match from {
                Some(t) => split_sql_source(t),
                None => (quote! { _ }, quote! { raw }),
            };
            if extract_generic_inner(ty, "Option").is_some() {
                quote! {
                    let #ident: #ty = match row
                        .get::<_, ::core::option::Option<#sql_ty>>(#idx)
                        .map_err(#krate::map_sql)?
                    {
                        ::core::option::Option::Some(raw) => ::core::option::Option::Some(
                            (#with)(#arg).map_err(|err| {
                                #krate::PortError::Corrupt(::std::string::ToString::to_string(&err))
                            })?,
                        ),
                        ::core::option::Option::None => ::core::option::Option::None,
                    };
                }
            } else {
                quote! {
                    let #ident: #ty = {
                        let raw: #sql_ty = row.get(#idx).map_err(#krate::map_sql)?;
                        (#with)(#arg).map_err(|err| {
                            #krate::PortError::Corrupt(::std::string::ToString::to_string(&err))
                        })?
                    };
                }
            }
        }
        RowMode::Bytes => {
            if let Some(inner) = extract_generic_inner(ty, "Option") {
                quote! {
                    let #ident: #ty = row
                        .get::<_, ::core::option::Option<::std::vec::Vec<u8>>>(#idx)
                        .map_err(#krate::map_sql)?
                        .map(<#inner as ::core::convert::From<::std::vec::Vec<u8>>>::from);
                }
            } else {
                quote! {
                    let #ident: #ty = <#ty as ::core::convert::From<::std::vec::Vec<u8>>>::from(
                        row.get::<_, ::std::vec::Vec<u8>>(#idx).map_err(#krate::map_sql)?,
                    );
                }
            }
        }
        RowMode::BoolInt => {
            if extract_generic_inner(ty, "Option").is_some() {
                quote! {
                    let #ident: #ty = row
                        .get::<_, ::core::option::Option<i64>>(#idx)
                        .map_err(#krate::map_sql)?
                        .map(|v| v != 0);
                }
            } else {
                quote! {
                    let #ident: #ty = row.get::<_, i64>(#idx).map_err(#krate::map_sql)? != 0;
                }
            }
        }
    }
}

pub fn expand(input: TokenStream) -> syn::Result<TokenStream> {
    let input: DeriveInput = syn::parse2(input)?;
    let container = parse_container_opts(&input.attrs)?;

    let syn::Data::Struct(data_struct) = &input.data else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "FromRow can only be derived for structs with named fields",
        ));
    };

    let Fields::Named(fields) = &data_struct.fields else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "FromRow can only be derived for structs with named fields",
        ));
    };

    let mut stmts = Vec::with_capacity(fields.named.len());
    let mut field_idents = Vec::with_capacity(fields.named.len());
    let mut col_idx = 0usize;

    for field in &fields.named {
        let Some(ident) = &field.ident else {
            continue;
        };
        let opts = parse_field_opts(&field.attrs)?;
        let stmt = generate_field_decode(ident, &field.ty, col_idx, &opts.mode, &container.krate);
        if !matches!(opts.mode, RowMode::Skip) {
            col_idx += 1;
        }
        stmts.push(stmt);
        field_idents.push(ident);
    }

    let krate = &container.krate;
    let struct_ident = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let row_binding = if col_idx == 0 {
        quote! { _row }
    } else {
        quote! { row }
    };

    Ok(quote! {
        impl #impl_generics #krate::FromRow for #struct_ident #ty_generics #where_clause {
            fn from_row(
                #row_binding: &#krate::Row<'_>,
            ) -> ::core::result::Result<Self, #krate::PortError> {
                #(#stmts)*
                ::core::result::Result::Ok(Self { #(#field_idents),* })
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use quote::quote;

    use super::expand;

    #[test]
    fn rejects_invalid_targets_and_conflicting_attributes() {
        assert!(expand(quote! { enum Bad { A } }).is_err());
        assert!(expand(quote! { struct Tuple(i64); }).is_err());
        assert!(
            expand(quote! {
                struct Conflict {
                    #[row(from_str, bytes)]
                    x: String,
                }
            })
            .is_err()
        );
        assert!(
            expand(quote! {
                #[from_row(unknown = "foo")]
                struct BadContainer { a: i64 }
            })
            .is_err()
        );
    }
}
