//! Whole sign-ins against a fake issuer on loopback, with the default HTTP client.
#![cfg(feature = "ureq-fetch")]

mod api;
mod desktop;
mod issuer;
mod secrets;
mod web;
