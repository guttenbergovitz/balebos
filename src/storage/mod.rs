pub mod migration;
pub mod reader;
pub mod sqlite;

#[cfg(feature = "parquet-archive")]
pub mod archive;

pub use self::sqlite::SqliteStorage;
use crate::error::Result;
use serde::Serialize;

/// Supported storage export and import formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Csv,
    Parquet,
}

impl ExportFormat {
    pub fn all() -> &'static [ExportFormat] {
        &[ExportFormat::Json, ExportFormat::Csv, ExportFormat::Parquet]
    }

    pub fn title(&self) -> &'static str {
        match self {
            ExportFormat::Json => "JSON",
            ExportFormat::Csv => "CSV",
            ExportFormat::Parquet => "Parquet",
        }
    }

    pub fn extension(&self) -> &'static str {
        match self {
            ExportFormat::Json => "json",
            ExportFormat::Csv => "csv",
            ExportFormat::Parquet => "parquet",
        }
    }

    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_lowercase().as_str() {
            "json" => Some(ExportFormat::Json),
            "csv" => Some(ExportFormat::Csv),
            "parquet" => Some(ExportFormat::Parquet),
            _ => None,
        }
    }
}

pub trait StorageEngine: Send + Sync {
    fn name(&self) -> String;
    fn save_string(&self, json: &str) -> Result<()>;
    fn save_string_batch(&self, json_lines: &[String]) -> Result<()>;
    fn read_all_records(&self) -> Result<crate::storage::reader::Records>;

    /// Read only records matching the given `record_type` discriminators,
    /// using storage indexes when available. Falls back to `read_all_records`
    /// for storage engines that do not support selective queries.
    fn read_records_by_types(
        &self,
        _record_types: &[&str],
    ) -> Result<crate::storage::reader::Records> {
        self.read_all_records()
    }

    /// Return per-`record_type` counts and the quarantined record count
    /// without deserialising every stored payload when the engine supports it.
    fn record_counts(&self) -> Result<(std::collections::BTreeMap<String, usize>, usize)> {
        let records = self.read_all_records()?;
        let mut counts = std::collections::BTreeMap::new();
        counts.insert("items".to_string(), records.items.len());
        counts.insert("dns_record".to_string(), records.dns_observations.len());
        counts.insert("http_check".to_string(), records.http_observations.len());
        counts.insert("finding".to_string(), records.findings.len());
        Ok((counts, records.skipped.len()))
    }

    /// Flush any buffered records to persistent storage.
    fn flush(&self) -> Result<()> {
        Ok(())
    }

    /// Cleanup old records based on retention policy
    fn cleanup_old_records(&self, _max_age_days: u32) -> Result<()> {
        // Default implementation does nothing
        Ok(())
    }

    /// Export all data to a file in specified format
    fn export_to_file(&self, _path: &str, _format: ExportFormat) -> Result<usize> {
        // Default implementation - override in concrete storage
        Err(crate::error::BalebosError::Storage(
            crate::error::StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Export not implemented for this storage engine",
            )),
        ))
    }

    /// Import data from a file
    fn import_from_file(&self, _path: &str, _format: ExportFormat) -> Result<usize> {
        // Default implementation - override in concrete storage
        Err(crate::error::BalebosError::Storage(
            crate::error::StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Import not implemented for this storage engine",
            )),
        ))
    }
}

pub trait StorageEngineExt {
    fn save<T: Serialize>(&self, data: &T) -> Result<()>;
    fn save_batch<T: Serialize>(&self, data: &[T]) -> Result<()>;
}

impl StorageEngineExt for dyn StorageEngine {
    fn save<T: Serialize>(&self, data: &T) -> Result<()> {
        let json = serde_json::to_string(data).map_err(crate::error::StorageError::from)?;
        self.save_string(&json)
    }

    fn save_batch<T: Serialize>(&self, data: &[T]) -> Result<()> {
        let mut lines = Vec::with_capacity(data.len());
        for item in data {
            lines.push(serde_json::to_string(item).map_err(crate::error::StorageError::from)?);
        }
        self.save_string_batch(&lines)
    }
}

// Implement for Arc<dyn StorageEngine> as well for convenience
impl<T: StorageEngine + ?Sized> StorageEngineExt for std::sync::Arc<T> {
    fn save<D: Serialize>(&self, data: &D) -> Result<()> {
        let json = serde_json::to_string(data).map_err(crate::error::StorageError::from)?;
        self.save_string(&json)
    }

    fn save_batch<D: Serialize>(&self, data: &[D]) -> Result<()> {
        let mut lines = Vec::with_capacity(data.len());
        for item in data {
            lines.push(serde_json::to_string(item).map_err(crate::error::StorageError::from)?);
        }
        self.save_string_batch(&lines)
    }
}
