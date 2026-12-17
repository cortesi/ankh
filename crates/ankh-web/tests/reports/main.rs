//! Tests of the routers of pinpoint, in process, against a fresh Postgres
//! database. They run against the
//! local Postgres (`cargo xtask db start`).

mod admin;
mod common;
mod submit;
