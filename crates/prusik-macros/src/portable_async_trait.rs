use proc_macro2::TokenStream;
use quote::quote;

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new_spanned(
            attr,
            "portable_async_trait does not accept arguments",
        ));
    }

    let parsed: syn::Item = syn::parse2(item)?;
    match parsed {
        syn::Item::Trait(_) | syn::Item::Impl(_) => Ok(quote! {
            #[cfg_attr(not(target_arch = "wasm32"), ::prusik_ports::__private::async_trait)]
            #[cfg_attr(target_arch = "wasm32", ::prusik_ports::__private::async_trait(?Send))]
            #parsed
        }),
        other => Err(syn::Error::new_spanned(
            other,
            "portable_async_trait can only be applied to a trait or impl block",
        )),
    }
}

#[cfg(test)]
mod tests {
    use quote::quote;

    use super::expand;

    #[test]
    fn expands_trait_and_impl_blocks() {
        let trait_out = expand(
            quote! {},
            quote! {
                pub trait Demo {
                    async fn ping(&self) -> Result<(), ()>;
                }
            },
        )
        .unwrap()
        .to_string();
        assert!(trait_out.contains("not (target_arch = \"wasm32\")"));
        assert!(trait_out.contains(":: prusik_ports :: __private :: async_trait (? Send)"));

        let impl_out = expand(
            quote! {},
            quote! {
                impl Demo for Foo {
                    async fn ping(&self) -> Result<(), ()> { Ok(()) }
                }
            },
        )
        .unwrap()
        .to_string();
        assert!(impl_out.contains(":: prusik_ports :: __private :: async_trait"));
    }

    #[test]
    fn rejects_arguments_and_non_trait_items() {
        assert!(expand(quote! { ?Send }, quote! { trait A {} }).is_err());
        assert!(expand(quote! {}, quote! { struct NotATrait; }).is_err());
    }
}
