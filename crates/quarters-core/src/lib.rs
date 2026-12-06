// SPDX-License-Identifier: AGPL-3.0-or-later
//! Portable state-profile primitives for Quarters.

mod agent;
mod command_links;
pub mod discovery;
mod environment;
mod error;
mod model;
mod probe;
mod store;
#[cfg(test)]
mod store_concurrency_tests;
mod store_lock;
mod store_policy;
mod store_recovery;
mod store_recovery_published;
mod text;

pub mod platform;

pub use agent::{AgentState, AgentStatus, run_ssh_agent_helper};
pub use command_links::{
    CommandLinkEntry, CommandLinkReport, CommandLinkState, inspect_command_links, validate_command_launcher,
};
pub use discovery::{
    CredentialShapeDisclosure, DiscoveryChild, DiscoveryClassCounts, DiscoveryDelta, DiscoveryLimits,
    DiscoveryObservation, DiscoveryPreview, DiscoveryReport, DiscoveryRootReport, DiscoverySelector, DiscoverySnapshot,
    DiscoveryTotals, HostStateAccess, preview as discovery_preview, report as discovery_report,
    snapshot as discovery_snapshot,
};
pub use environment::{EnvironmentPlan, HostEnvironment, host_command_environment};
pub use error::{ErrorKind, QuartersError, Result};
pub use model::{
    LATEST_SCHEMA_VERSION, PROFILE_SCHEMA_VERSION, STABLE_SCHEMA_VERSION, SUPPORTED_SCHEMA_VERSIONS, Space, SpaceId,
    SpaceLayout, SpaceManifest, SpaceName, WORKSPACE_SCHEMA_VERSION,
};
pub use platform::{
    Capabilities, CapabilityStatus, ConfinementGrant, ConfinementPlan, ConfinementRequest, LegacyTiocstiStatus,
    UserConfinementGrant, UserGrantAccess, WorkingDirectory,
};
pub use probe::{CompatibilityTier, ToolProbe, executable_matches, tool_probes};
pub use store::artifact::{
    Artifact, ArtifactCounts, ArtifactId, ArtifactInspection, ArtifactKind, ArtifactManifest, ArtifactMutationReport,
    ArtifactName, ArtifactOrigin, ArtifactReport, BundleExportReport, BundleHeader, BundleImportReport,
    ContentIntegrity, ExportKeyReport, ImportedBundleProvenance, RollbackInventory, RollbackIssue, RollbackMode,
    RollbackObservation, RollbackRecoveryAction, RollbackReport, SourceIdentity, SourceQuiescence, SourceStatus,
    TemplateUseReport,
};
pub use store::lifecycle::{CloneCounts, CloneExclusions, CloneLimits, CloneMode, ClonePolicy, CloneReport};
pub use store::{
    DiscoveryLease, FreezeReport, FreezeState, HostForkFile, HostForkIneligible, HostForkMode, HostForkOptions,
    HostForkPolicy, HostForkReport, LeaseState, SpaceInspection, SpaceLease, SpaceRenameReport, SpaceUpgradeReport,
    Store, StoreLayoutDiagnosis,
};
pub use store_recovery::RecoverySummary;
pub use text::{encode_untrusted_text_hex_bounded, escape_untrusted_text, escape_untrusted_text_bounded};
