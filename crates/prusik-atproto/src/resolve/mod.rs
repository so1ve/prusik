mod cache;
mod did_doc;
mod handle;

pub use cache::IdentityCache;
pub use did_doc::{ResolvedIdentity, document_url, parse_did_document, resolve_did};
pub use handle::{DOH_ENDPOINT, resolve_handle_dns_txt, resolve_handle_well_known};

#[cfg(test)]
mod tests;
