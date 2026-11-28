//! Filter list management API calls

use super::auth::MessageResponse;
use super::client::{ApiClient, ApiError};

// Wire DTOs come from the shared `api-types` crate (single source of truth).
// Aliases preserve the names the UI pages already use.
pub use api_types::FilterListResponse as FilterList;
pub use api_types::{
    AddFilterListRequest, ApplyCollectionRequest, ApplyCollectionResponse, BlockedEntry,
    BuildState, BuildSummary, CatalogueEntryResponse, CatalogueResponse, CatalogueStatus,
    CollectionResponse, CustomRulesResponse, DisableCollectionResponse, ListLinesPage, ListReport,
    RecentBlockedResponse, UpdateCustomRulesRequest, UpdateFilterListRequest, ValidateRulesRequest,
    ValidateRulesResponse,
};
/// Where a page of lines starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineSeek {
    First,
    /// A `next_cursor` or `prev_cursor`.
    Cursor(String),
    /// The first matching line at or after this source line.
    FromLine(usize),
    /// This position among the matching lines.
    Offset(usize),
}

pub type FilterListsResponse = api_types::Page<FilterList>;

/// Filter blocking statistics.
pub use api_types::FilterStatsResponse as FilterStats;
pub use api_types::{FilterListCounts, FilterListsPage, TestUrlRequest, TestUrlResponse};

/// Relative time from an RFC 3339 timestamp ("3 h ago"); "never" when absent.
pub fn ago_rfc3339(ts: Option<&str>) -> String {
    let Some(ts) = ts else { return "never".into() };
    let ms = js_sys::Date::parse(ts);
    if ms.is_nan() {
        return ts.to_string();
    }
    let d = ((js_sys::Date::now() - ms) / 1000.0).max(0.0) as u64;
    match d {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", d / 60),
        3600..=86399 => format!("{} h ago", d / 3600),
        _ => format!("{} d ago", d / 86400),
    }
}

impl ApiClient {
    /// List filter lists with pagination
    pub async fn list_filter_lists(
        &self,
        page: u32,
        limit: u32,
    ) -> Result<FilterListsResponse, ApiError> {
        self.get(&format!("/lists?page={}&limit={}", page, limit))
            .await
    }

    /// Get a specific filter list
    /// Cursor-paged lists. `status`: "" | on | off | attn; `sort`: name | rules | updated;
    /// `from` seeks to a prefix (name only).
    pub async fn list_filter_lists_paged(
        &self,
        q: &str,
        status: &str,
        sort: &str,
        cursor: Option<&str>,
        from: Option<&str>,
        limit: u32,
    ) -> Result<FilterListsPage, ApiError> {
        let mut path = format!(
            "/lists?limit={limit}&sort={sort}&q={}",
            js_sys::encode_uri_component(q.trim())
        );
        if !status.is_empty() {
            path.push_str(&format!("&status={status}"));
        }
        if let Some(c) = cursor {
            path.push_str(&format!("&cursor={}", js_sys::encode_uri_component(c)));
        }
        if let Some(f) = from {
            path.push_str(&format!("&from={}", js_sys::encode_uri_component(f)));
        }
        self.get(&path).await
    }

    /// Refresh one list (rebuilds the engine).
    pub async fn refresh_list(
        &self,
        id: &str,
    ) -> Result<api_types::EngineStatusResponse, ApiError> {
        self.post(&format!("/lists/{id}/refresh"), &()).await
    }

    /// Refresh every enabled list.
    pub async fn refresh_all_lists(&self) -> Result<api_types::EngineStatusResponse, ApiError> {
        self.post("/lists/refresh", &()).await
    }

    /// Which rule decides a URL, for a request of this resource type (`""` = other).
    pub async fn test_url(
        &self,
        url: &str,
        source_url: &str,
        resource_type: &str,
    ) -> Result<TestUrlResponse, ApiError> {
        self.post(
            "/rules/test",
            &TestUrlRequest {
                url: url.to_string(),
                source_url: Some(source_url.trim().to_string()).filter(|s| !s.is_empty()),
                resource_type: Some(resource_type.to_string()).filter(|t| !t.is_empty()),
            },
        )
        .await
    }

    pub async fn get_filter_list(&self, id: &str) -> Result<FilterList, ApiError> {
        self.get(&format!("/lists/{}", id)).await
    }

    /// Add a new filter list
    #[allow(clippy::too_many_arguments)]
    pub async fn add_filter_list(
        &self,
        id: &str,
        name: &str,
        url: &str,
        enabled: bool,
        format: &str,
        allowlist: bool,
        trusted: bool,
    ) -> Result<FilterList, ApiError> {
        let req = AddFilterListRequest {
            id: id.to_string(),
            name: name.to_string(),
            url: url.to_string(),
            enabled: Some(enabled),
            format: Some(format.to_string()),
            allowlist: Some(allowlist),
            trusted: Some(trusted),
        };
        self.post("/lists", &req).await
    }

    /// Update a filter list
    pub async fn update_filter_list(
        &self,
        id: &str,
        update: &UpdateFilterListRequest,
    ) -> Result<FilterList, ApiError> {
        self.put(&format!("/lists/{}", id), update).await
    }

    /// Delete a filter list
    pub async fn delete_filter_list(&self, id: &str) -> Result<MessageResponse, ApiError> {
        self.delete(&format!("/lists/{}", id)).await
    }

    /// Get filter statistics
    pub async fn get_filter_stats(&self) -> Result<FilterStats, ApiError> {
        self.get("/stats/filter").await
    }

    /// Reset filter statistics
    pub async fn reset_filter_stats(&self) -> Result<MessageResponse, ApiError> {
        self.post("/stats/filter/reset", &()).await
    }

    /// Get the custom filter rules and their `ETag`
    pub async fn get_custom_rules(
        &self,
    ) -> Result<(CustomRulesResponse, Option<String>), ApiError> {
        self.get_etag("/rules/custom").await
    }

    /// Replace the custom filter rules; `etag` is the one from the last read (lost-update guard)
    pub async fn update_custom_rules(
        &self,
        rules: &str,
        etag: &str,
    ) -> Result<(CustomRulesResponse, Option<String>), ApiError> {
        let req = UpdateCustomRulesRequest {
            rules: rules.to_string(),
        };
        self.put_if_match("/rules/custom", &req, etag).await
    }

    /// Toggle enabled / allowlist of a list (only the given fields change)
    pub async fn set_list_flags(
        &self,
        id: &str,
        enabled: Option<bool>,
        allowlist: Option<bool>,
    ) -> Result<FilterList, ApiError> {
        let req = UpdateFilterListRequest {
            name: None,
            url: None,
            enabled,
            format: None,
            allowlist,
            trusted: None,
        };
        self.update_filter_list(id, &req).await
    }

    /// Trust or distrust a list's code-running extended rules (needs `lists:write`; audited)
    pub async fn set_list_trusted(&self, id: &str, trusted: bool) -> Result<FilterList, ApiError> {
        let req = UpdateFilterListRequest {
            name: None,
            url: None,
            enabled: None,
            format: None,
            allowlist: None,
            trusted: Some(trusted),
        };
        self.update_filter_list(id, &req).await
    }

    /// Build state and totals of the installed engine
    pub async fn get_build_summary(&self) -> Result<BuildSummary, ApiError> {
        self.get("/engine/build").await
    }

    /// The catalogue of well-known lists
    pub async fn get_catalogue(&self) -> Result<CatalogueResponse, ApiError> {
        self.get("/lists/catalogue").await
    }

    /// Add a catalogue entry as a list
    pub async fn add_from_catalogue(&self, id: &str) -> Result<FilterList, ApiError> {
        self.post(&format!("/lists/catalogue/{}", id), &()).await
    }

    /// Recently blocked requests, newest first, with optional filters
    pub async fn get_recent_blocked(
        &self,
        limit: u32,
        client: &str,
        host: &str,
        list_id: &str,
    ) -> Result<RecentBlockedResponse, ApiError> {
        let mut path = format!("/stats/blocked/recent?limit={limit}");
        for (k, v) in [("client", client), ("host", host), ("list_id", list_id)] {
            if !v.trim().is_empty() {
                path.push_str(&format!("&{k}={}", js_sys::encode_uri_component(v.trim())));
            }
        }
        self.get(&path).await
    }

    /// A page of a list's source lines with the build's verdict on each (`status` is the
    /// comma-separated filter, `q` a substring of the rule), from `seek`.
    pub async fn list_lines(
        &self,
        id: &str,
        status: &str,
        q: &str,
        seek: &LineSeek,
        limit: u32,
    ) -> Result<ListLinesPage, ApiError> {
        let enc = |s: &str| String::from(js_sys::encode_uri_component(s));
        let mut path = format!("/lists/{}/lines?limit={limit}", enc(id));
        if !status.is_empty() {
            path.push_str(&format!("&status={}", enc(status)));
        }
        if !q.trim().is_empty() {
            path.push_str(&format!("&q={}", enc(q.trim())));
        }
        match seek {
            LineSeek::First => {}
            LineSeek::Cursor(c) => path.push_str(&format!("&cursor={}", enc(c))),
            LineSeek::FromLine(n) => path.push_str(&format!("&from_line={n}")),
            LineSeek::Offset(n) => path.push_str(&format!("&offset={n}")),
        }
        self.get(&path).await
    }

    /// Fetch the current `ETag` of the custom rules, leaving what the user typed alone.
    pub async fn custom_rules_etag(&self) -> Result<Option<String>, ApiError> {
        self.get_custom_rules().await.map(|(_, tag)| tag)
    }

    /// What a build would make of each line of `rules`, judged as the user's own (trusted) rules.
    pub async fn validate_my_rules(&self, rules: &str) -> Result<ValidateRulesResponse, ApiError> {
        self.post(
            "/rules/validate",
            &ValidateRulesRequest {
                rules: rules.to_string(),
                format: None,
                allowlist: None,
                trusted: Some(true),
            },
        )
        .await
    }

    /// Check the argus-lists catalogue now.
    pub async fn refresh_catalogue(&self) -> Result<CatalogueStatus, ApiError> {
        self.post("/lists/catalogue/refresh", &()).await
    }

    /// What applying (or only previewing) a collection does.
    pub async fn apply_collection(
        &self,
        id: &str,
        dry_run: bool,
    ) -> Result<ApplyCollectionResponse, ApiError> {
        self.post(
            &format!("/lists/catalogue/collections/{id}/apply"),
            &ApplyCollectionRequest { dry_run },
        )
        .await
    }

    /// Turn every list of a collection off (they stay installed).
    pub async fn disable_collection(
        &self,
        id: &str,
    ) -> Result<DisableCollectionResponse, ApiError> {
        self.post(&format!("/lists/catalogue/collections/{id}/disable"), &())
            .await
    }
}
