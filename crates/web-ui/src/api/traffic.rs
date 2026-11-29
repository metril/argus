//! Traffic accounting (`/api/v1/stats/traffic`).

use super::auth::MessageResponse;
use super::client::{ApiClient, ApiError};

pub use api_types::{TrafficResponse, TrafficRowDto};

impl ApiClient {
    /// One row per device (`group=device`) or host (`group=host`, optionally of one device).
    pub async fn get_traffic(
        &self,
        group: &str,
        device: Option<&str>,
        sort: &str,
        limit: u32,
    ) -> Result<TrafficResponse, ApiError> {
        let mut path = format!("/stats/traffic?group={group}&sort={sort}&limit={limit}");
        if let Some(d) = device {
            path.push_str("&device=");
            path.push_str(&String::from(js_sys::encode_uri_component(d)));
        }
        self.get(&path).await
    }

    /// Clear every traffic counter.
    pub async fn reset_traffic(&self) -> Result<MessageResponse, ApiError> {
        self.post("/stats/traffic/reset", &serde_json::json!({}))
            .await
    }
}
