//! Nemo HTTPS Gateway binary entrypoint.
//! Modular responsibilities aligned with Comfort Framework 1.7 and Kelp 0.9.
mod accounts;
mod authentication;
mod cache;
mod configuration;
mod content;
mod gateway;
mod integration;
mod maintenance;
mod observability;
mod providers;
mod routing;
mod security;
mod sessions;
mod tickets;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    gateway::run().await
}
