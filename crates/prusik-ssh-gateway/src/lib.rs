#![forbid(unsafe_code)]
//! Library support for `prusik-ssh-gateway`, exposing the optional Topology B
//! HTTP/WebSocket reverse proxy alongside the stateless SSH gateway binary.

pub mod http_proxy;
