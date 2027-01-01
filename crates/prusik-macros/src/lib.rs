#![forbid(unsafe_code)]
//! Procedural macros for the `prusik` workspace (`portable_async_trait`,
//! `XrpcQuery`).

mod portable_async_trait;
mod xrpc_query;

use proc_macro::TokenStream;

/// Marks an async trait or impl as `Send` on native and `?Send` on `wasm32`.
#[proc_macro_attribute]
pub fn portable_async_trait(attr: TokenStream, item: TokenStream) -> TokenStream {
    portable_async_trait::expand(attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Derives `DecodeQuery` (and `EncodeQuery` unless `decode_only`) for XRPC
/// query structs.
#[proc_macro_derive(XrpcQuery, attributes(query))]
pub fn derive_xrpc_query(input: TokenStream) -> TokenStream {
    xrpc_query::expand(input.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

fn path_last_segment(ty: &syn::Type) -> Option<&syn::PathSegment> {
    let syn::Type::Path(tp) = ty else { return None };

    tp.qself
        .is_none()
        .then(|| tp.path.segments.last())
        .flatten()
}

fn has_generic_wrapper(ty: &syn::Type, wrapper: &str) -> bool {
    let Some(last) = path_last_segment(ty) else {
        return false;
    };
    if last.ident != wrapper {
        return false;
    }

    matches!(
        &last.arguments,
        syn::PathArguments::AngleBracketed(args)
            if args.args.len() == 1 && matches!(args.args.first(), Some(syn::GenericArgument::Type(_)))
    )
}

fn is_ident_type(ty: &syn::Type, name: &str) -> bool {
    path_last_segment(ty).is_some_and(|last| {
        last.ident == name && matches!(last.arguments, syn::PathArguments::None)
    })
}
