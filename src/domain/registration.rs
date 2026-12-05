//! Authoritative domain registration observations from RDAP and WHOIS.
//!
//! Moved out of the retired `org` subsystem (ADR 0008); serialised under the
//! existing `org_domain_registration` discriminator for lossless compatibility
//! with persisted SQLite databases.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::inventory::ItemType;

/// Contact entry reported by RDAP or WHOIS for a domain registration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainContact {
    pub name: Option<String>,
    pub organization: Option<String>,
    pub email: Option<String>,
}

/// View projection of domain registration details for TUI and reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRegistration {
    pub domain: String,
    pub registrar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iana_registrar_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registrar_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<String>,
    pub registered_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    pub status: Vec<String>,
    pub registrant: Option<DomainContact>,
    pub admin: Option<DomainContact>,
    pub tech: Option<DomainContact>,
    pub source: String,
}

/// Persisted domain registration observation record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRegistrationRecord {
    pub item_type: ItemType,
    pub domain: String,
    pub registrar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iana_registrar_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registrar_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_dates: Vec<(String, String)>,
    pub registered_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    pub status: Vec<String>,
    pub registrant: Option<DomainContact>,
    pub admin: Option<DomainContact>,
    pub tech: Option<DomainContact>,
    pub source: String,
    pub created_at: DateTime<Utc>,
}

impl DomainRegistrationRecord {
    pub fn new(domain: String, source: String) -> Self {
        Self {
            item_type: ItemType::OrgDomainRegistration,
            domain,
            registrar: None,
            iana_registrar_id: None,
            registrar_handle: None,
            completeness: None,
            raw_dates: Vec::new(),
            registered_at: None,
            expires_at: None,
            updated_at: None,
            status: Vec::new(),
            registrant: None,
            admin: None,
            tech: None,
            source,
            created_at: Utc::now(),
        }
    }
}
