#![forbid(unsafe_code)]
//! Procedural macros for the `prusik` workspace:
//!
//! - [`portable_async_trait`]: expands to `#[async_trait]` on native targets
//!   and `#[async_trait(?Send)]` on `wasm32`.
//! - [`XrpcQuery`]: derives `DecodeQuery` and `EncodeQuery` for typed XRPC
//!   query parameter structs.
//! - [`FromRow`]: derives positional SQLite row decoding into domain types.

mod from_row;
mod portable_async_trait;
mod xrpc_query;

use proc_macro::TokenStream;

/// Marks an async trait definition or implementation as `Send` on native
/// multi-threaded targets and `?Send` on `wasm32`.
#[proc_macro_attribute]
pub fn portable_async_trait(attr: TokenStream, item: TokenStream) -> TokenStream {
    portable_async_trait::expand(attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Derives `prusik_protocol::xrpc::DecodeQuery` and
/// `prusik_protocol::xrpc::EncodeQuery` for an XRPC query parameter struct.
///
/// Container attributes (`#[query(...)]`):
/// - `decode_only`: generate only `DecodeQuery` (required when using any
///   decode-only field attribute below)
/// - `rename_all = "camelCase"`
///
/// Field attributes (`#[query(...)]`):
/// - `rename = "wireKey"`: override the query parameter key name
/// - `default` *(decode-only)*: missing/empty decodes to `Default::default()`
///   (on `bool`, `"true" | "1"` -> `true`, otherwise `false`)
/// - `limit(default = EXPR, max = EXPR [, strict])` *(decode-only)*: positive
///   integer limit clamped to `1..=max` (or rejected outside `1..=max` when
///   `strict`)
/// - `opt_limit` *(decode-only)*: optional integer (`Option<T>`) returning
///   `"{key} must be an integer"` on parse failure
/// - `csv` / `csv(non_empty, max = EXPR)` *(decode-only)*: splits repeated &
///   comma-separated `Vec<T>` values, trimming and ignoring empty items and
///   stopping immediately before parsing past `max`
/// - `parse = "fn_path"` *(decode-only)*: custom `fn(Option<&str>) -> Result<T,
///   E>` where `E: Into<WireError>`
#[proc_macro_derive(XrpcQuery, attributes(query))]
pub fn derive_xrpc_query(input: TokenStream) -> TokenStream {
    xrpc_query::expand(input.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Derives positional SQLite row decoding (`FromRow`) for a struct.
///
/// Container attribute (`#[from_row(...)]`):
/// - `crate = "path::to::session"`: module exporting `FromRow`, `SqlRow`, and
///   `PortError` (defaults to `crate::session`)
///
/// Field attributes (`#[row(...)]`):
/// - *(none)*: `row.get::<T>(idx)?`
/// - `from_str`: reads `String` (or `Option<String>` for `Option<T>`) and
///   parses via `FromStr`
/// - `try_from = "RawTy"`: reads `RawTy` (or `Option<RawTy>`) and converts via
///   `TryFrom`
/// - `map(from = "RawTy", with = "fn_path")`: reads `RawTy` (or
///   `Option<RawTy>`) and applies infallible `fn_path` (`from = "&[u8]"` reads
///   `Vec<u8>` and passes a byte slice)
/// - `parse(from = "RawTy", with = "fn_path")`: reads `RawTy` (or
///   `Option<RawTy>`) and applies fallible `fn_path` (`from = "&[u8]"` reads
///   `Vec<u8>` and passes a byte slice)
/// - `bytes`: reads `Vec<u8>` (or `Option<Vec<u8>>`) and converts via
///   `From<Vec<u8>>` (e.g. `bytes::Bytes`)
/// - `bool_int`: reads `i64` (or `Option<i64>`) and converts via `!= 0`
#[proc_macro_derive(FromRow, attributes(from_row, row))]
pub fn derive_from_row(input: TokenStream) -> TokenStream {
    from_row::expand(input.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

pub(crate) fn extract_generic_inner<'a>(ty: &'a syn::Type, wrapper: &str) -> Option<&'a syn::Type> {
    let syn::Type::Path(type_path) = ty else {
        return None;
    };
    if type_path.qself.is_some() {
        return None;
    }
    let last = type_path.path.segments.last()?;
    if last.ident != wrapper {
        return None;
    }
    let syn::PathArguments::AngleBracketed(args) = &last.arguments else {
        return None;
    };
    if args.args.len() != 1 {
        return None;
    }
    match args.args.first()? {
        syn::GenericArgument::Type(inner) => Some(inner),
        _ => None,
    }
}

pub(crate) fn is_ident_type(ty: &syn::Type, name: &str) -> bool {
    let syn::Type::Path(type_path) = ty else {
        return false;
    };
    if type_path.qself.is_some() {
        return false;
    }
    let Some(last) = type_path.path.segments.last() else {
        return false;
    };
    last.ident == name && matches!(last.arguments, syn::PathArguments::None)
}
