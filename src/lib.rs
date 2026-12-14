#![deny(unsafe_code)]
#![warn(missing_docs, clippy::all)]
//! # Deterministic Intelligence Orchestrator (DIO)
//!
//! Production-grade control plane for deterministic, auditable,
//! and policy-bounded intelligence execution.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[allow(unsafe_code)] // the OS random call in the vendored protocol file
mod agios_wire;
mod agios_wire_json;
pub mod interface;
mod wire_impls;

// =============================================================================
// ERROR TYPES
// =============================================================================

/// Errors that can occur during DIO operations.
#[derive(Debug, Error)]
pub enum DioError {
    /// Validation error with a descriptive message.
    #[error("Validation error: {0}")]
    Validation(String),

    /// Policy violation with type and details.
    #[error("Policy violation [{policy_type}]: {message}")]
    PolicyViolation {
        /// Human-readable violation message.
        message: String,
        /// The type of policy that was violated.
        policy_type: PolicyType,
        /// Additional context or metadata about the violation.
        details: HashMap<String, serde_json::Value>,
    },

    /// Execution error with a descriptive message.
    #[error("Execution error: {0}")]
    Execution(String),

    /// Graph structure error with a descriptive message.
    #[error("Graph error: {0}")]
    Graph(String),

    /// Cryptographic integrity error with a descriptive message.
    #[error("Integrity error: {0}")]
    Integrity(String),

    /// State transition or lifecycle error with a descriptive message.
    #[error("State error: {0}")]
    State(String),
}

/// Result type alias for DIO operations.
pub type DioResult<T> = Result<T, DioError>;

// =============================================================================
// ENUMS - With Display instead of ToString (idiomatic Rust)
// =============================================================================

/// Types of nodes within an execution graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    /// A node that invokes an AI model.
    ModelCall,
    /// A node that invokes an external tool.
    ToolCall,
    /// A node that makes a branching decision.
    Decision,
    /// A node that handles retry logic.
    Retry,
    /// A node that performs an observable side effect.
    SideEffect,
    /// A node that produces final output.
    Output,
}

impl std::fmt::Display for NodeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ModelCall => write!(f, "model_call"),
            Self::ToolCall => write!(f, "tool_call"),
            Self::Decision => write!(f, "decision"),
            Self::Retry => write!(f, "retry"),
            Self::SideEffect => write!(f, "side_effect"),
            Self::Output => write!(f, "output"),
        }
    }
}

/// Categories of governance policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyType {
    /// Restricts which models can be invoked.
    ModelAccess,
    /// Restricts which tools can be invoked.
    ToolAccess,
    /// Caps resource consumption (tokens, time, retries).
    ResourceLimits,
    /// Controls data leaving the system.
    DataEgress,
    /// Governs retry attempts and backoff.
    RetryBehavior,
    /// Validates and restricts side effects.
    SideEffects,
    /// Enforces maximum execution cost.
    CostCeiling,
    /// Requires explicit human authorization.
    HumanApproval,
}

impl std::fmt::Display for PolicyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ModelAccess => write!(f, "model_access"),
            Self::ToolAccess => write!(f, "tool_access"),
            Self::ResourceLimits => write!(f, "resource_limits"),
            Self::DataEgress => write!(f, "data_egress"),
            Self::RetryBehavior => write!(f, "retry_behavior"),
            Self::SideEffects => write!(f, "side_effects"),
            Self::CostCeiling => write!(f, "cost_ceiling"),
            Self::HumanApproval => write!(f, "human_approval"),
        }
    }
}

/// Types of events recorded in the execution transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryType {
    /// Graph submitted for execution.
    Submission,
    /// Node execution began.
    NodeStart,
    /// Node execution finished successfully.
    NodeComplete,
    /// Node execution failed.
    NodeFailure,
    /// Overall execution failed.
    Failure,
    /// Overall execution completed successfully.
    Completion,
    /// A policy rule was violated.
    PolicyViolation,
    /// A policy rule explicitly authorized an operation.
    PolicyDecision,
}

impl std::fmt::Display for EntryType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Submission => write!(f, "submission"),
            Self::NodeStart => write!(f, "node_start"),
            Self::NodeComplete => write!(f, "node_complete"),
            Self::NodeFailure => write!(f, "node_failure"),
            Self::Failure => write!(f, "failure"),
            Self::Completion => write!(f, "completion"),
            Self::PolicyViolation => write!(f, "policy_violation"),
            Self::PolicyDecision => write!(f, "policy_decision"),
        }
    }
}

/// Classification of a node's determinism characteristics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Determinism {
    /// Produces identical output for identical input every time.
    Deterministic,
    /// May vary within bounded constraints (e.g., sampling temperature).
    BoundedNondeterministic,
    /// Depends on external or unpredictable factors.
    ExternalNondeterministic,
}

impl std::fmt::Display for Determinism {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Deterministic => write!(f, "deterministic"),
            Self::BoundedNondeterministic => write!(f, "bounded_nondeterministic"),
            Self::ExternalNondeterministic => write!(f, "external_nondeterministic"),
        }
    }
}

/// Lifecycle status of an execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    /// Awaiting execution.
    Pending,
    /// Currently executing.
    Running,
    /// Finished successfully.
    Completed,
    /// Finished with an error.
    Failed,
    /// Blocked by policy or dependency.
    Blocked,
}

impl std::fmt::Display for ExecutionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Running => write!(f, "running"),
            Self::Completed => write!(f, "completed"),
            Self::Failed => write!(f, "failed"),
            Self::Blocked => write!(f, "blocked"),
        }
    }
}

// =============================================================================
// GRAPH NODE - Type-safe determinism
// =============================================================================

/// A single node within an execution graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    /// Unique identifier for the node.
    pub id: String,
    /// The functional type of this node.
    #[serde(rename = "type")]
    pub node_type: NodeType,
    /// Node-specific configuration and parameters.
    pub data: HashMap<String, serde_json::Value>,
    /// Determinism classification for this node.
    pub determinism: Determinism,
    /// IDs of nodes that must complete before this node runs.
    pub dependencies: Vec<String>,
    /// Additional non-functional metadata.
    pub metadata: HashMap<String, serde_json::Value>,
}

impl GraphNode {
    /// Creates a new validated graph node.
    pub fn new(
        id: String,
        node_type: NodeType,
        data: HashMap<String, serde_json::Value>,
        determinism: Determinism,
        dependencies: Vec<String>,
        metadata: HashMap<String, serde_json::Value>,
    ) -> DioResult<Self> {
        let node = Self {
            id,
            node_type,
            data,
            determinism,
            dependencies,
            metadata,
        };
        node.validate()?;
        Ok(node)
    }

    /// Validates a node, including instances created through deserialization.
    pub fn validate(&self) -> DioResult<()> {
        if self.id.trim().is_empty() {
            return Err(DioError::Validation("Node ID cannot be empty".into()));
        }
        if !self
            .id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(DioError::Validation(format!(
                "Node ID '{}' contains invalid characters",
                self.id
            )));
        }

        let mut dependencies = HashSet::new();
        for dependency in &self.dependencies {
            if dependency.trim().is_empty()
                || !dependency
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(DioError::Validation(format!(
                    "Node '{}' has invalid dependency ID '{}'",
                    self.id, dependency
                )));
            }
            if !dependencies.insert(dependency) {
                return Err(DioError::Validation(format!(
                    "Node '{}' has duplicate dependency '{}'",
                    self.id, dependency
                )));
            }
        }

        for key in ["tokens", "time_seconds", "retry_count"] {
            if let Some(value) = self.data.get(key) {
                if value.as_u64().is_none() {
                    return Err(DioError::Validation(format!(
                        "Node '{}' field '{}' must be a non-negative integer",
                        self.id, key
                    )));
                }
            }
        }

        for key in ["cost", "estimated_cost"] {
            if let Some(value) = self.data.get(key) {
                let Some(cost) = value.as_f64() else {
                    return Err(DioError::Validation(format!(
                        "Node '{}' field '{}' must be numeric",
                        self.id, key
                    )));
                };
                if !cost.is_finite() || cost < 0.0 {
                    return Err(DioError::Validation(format!(
                        "Node '{}' field '{}' must be finite and non-negative",
                        self.id, key
                    )));
                }
            }
        }

        if let Some(egress_domain) = self.data.get("egress_domain") {
            if egress_domain
                .as_str()
                .is_none_or(|domain| domain.trim().is_empty())
            {
                return Err(DioError::Validation(format!(
                    "Node '{}' field 'egress_domain' must be a non-empty string",
                    self.id
                )));
            }
        }

        Ok(())
    }
}

// =============================================================================
// EXECUTION GRAPH - Deterministic hashing via sorted canonical form
// =============================================================================

/// An immutable, declarative workflow description.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionGraph {
    /// All nodes in the workflow.
    pub nodes: Vec<GraphNode>,
    /// Workflow-level metadata.
    pub metadata: HashMap<String, serde_json::Value>,
    /// Schema or protocol version of the graph.
    pub version: String,
}

impl ExecutionGraph {
    /// Creates a new validated execution graph.
    pub fn new(
        nodes: Vec<GraphNode>,
        metadata: HashMap<String, serde_json::Value>,
        version: String,
    ) -> DioResult<Self> {
        let graph = Self {
            nodes,
            metadata,
            version,
        };
        graph.validate()?;
        Ok(graph)
    }

    /// Deterministic hash: sorts nodes by ID, sorts all map keys
    pub fn hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.canonical_bytes());
        format!("{:x}", hasher.finalize())
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        let mut sorted_nodes = self.nodes.clone();
        sorted_nodes.sort_by(|a, b| a.id.cmp(&b.id));

        let canonical = serde_json::json!({
            "version": self.version,
            "metadata": Self::sorted_map(&self.metadata),
            "nodes": sorted_nodes.iter().map(|n| self.canonical_node(n)).collect::<Vec<_>>()
        });

        serde_json::to_vec(&canonical).unwrap_or_default()
    }

    fn canonical_node(&self, node: &GraphNode) -> serde_json::Value {
        let mut deps = node.dependencies.clone();
        deps.sort();

        serde_json::json!({
            "id": node.id,
            "type": node.node_type.to_string(),
            "determinism": node.determinism.to_string(),
            "dependencies": deps,
            "data": Self::sorted_map(&node.data),
            "metadata": Self::sorted_map(&node.metadata)
        })
    }

    fn sorted_map(map: &HashMap<String, serde_json::Value>) -> serde_json::Value {
        let mut keys: Vec<_> = map.keys().collect();
        keys.sort();
        let sorted: serde_json::Map<String, serde_json::Value> = keys
            .into_iter()
            .map(|k| (k.clone(), map[k].clone()))
            .collect();
        serde_json::Value::Object(sorted)
    }

    /// Validate: no cycles, no missing deps. Returns detailed error.
    pub fn validate(&self) -> DioResult<()> {
        if self.nodes.is_empty() {
            return Err(DioError::Graph(
                "Graph must contain at least one node".into(),
            ));
        }
        if self.version != "1.0" {
            return Err(DioError::Graph(format!(
                "Unsupported graph version '{}'; expected '1.0'",
                self.version
            )));
        }

        let mut seen_ids = HashSet::new();
        for node in &self.nodes {
            node.validate()?;
            if !seen_ids.insert(node.id.as_str()) {
                return Err(DioError::Graph(format!("Duplicate node ID: {}", node.id)));
            }
        }

        for key in ["cost", "estimated_cost"] {
            if let Some(value) = self.metadata.get(key) {
                let Some(cost) = value.as_f64() else {
                    return Err(DioError::Graph(format!(
                        "Graph field '{}' must be numeric",
                        key
                    )));
                };
                if !cost.is_finite() || cost < 0.0 {
                    return Err(DioError::Graph(format!(
                        "Graph field '{}' must be finite and non-negative",
                        key
                    )));
                }
            }
        }

        let node_ids: HashSet<_> = self.nodes.iter().map(|n| n.id.as_str()).collect();

        // Check missing dependencies
        for node in &self.nodes {
            for dep in &node.dependencies {
                if !node_ids.contains(dep.as_str()) {
                    return Err(DioError::Graph(format!(
                        "Node '{}' references missing dependency '{}'",
                        node.id, dep
                    )));
                }
            }
        }

        // Check cycles via DFS
        let mut visited = HashSet::new();
        let mut rec_stack = HashSet::new();

        for node in &self.nodes {
            if let Some(cycle) = self.detect_cycle(&node.id, &mut visited, &mut rec_stack) {
                return Err(DioError::Graph(format!(
                    "Circular dependency detected at node '{}'",
                    cycle
                )));
            }
        }

        Ok(())
    }

    fn detect_cycle(
        &self,
        node_id: &str,
        visited: &mut HashSet<String>,
        rec_stack: &mut HashSet<String>,
    ) -> Option<String> {
        if rec_stack.contains(node_id) {
            return Some(node_id.to_string());
        }
        if visited.contains(node_id) {
            return None;
        }

        visited.insert(node_id.to_string());
        rec_stack.insert(node_id.to_string());

        if let Some(node) = self.get_node(node_id) {
            for dep in &node.dependencies {
                if let Some(cycle) = self.detect_cycle(dep, visited, rec_stack) {
                    return Some(cycle);
                }
            }
        }

        rec_stack.remove(node_id);
        None
    }

    /// Retrieves a node by its unique identifier.
    pub fn get_node(&self, id: &str) -> Option<&GraphNode> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Retrieves all nodes matching a specific type.
    pub fn get_nodes_by_type(&self, node_type: NodeType) -> Vec<&GraphNode> {
        self.nodes
            .iter()
            .filter(|n| n.node_type == node_type)
            .collect()
    }
}

// =============================================================================
// POLICY RULE
// =============================================================================

/// A single governance rule evaluated before execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Unique identifier for the rule.
    pub id: String,
    /// The category of policy this rule enforces.
    #[serde(rename = "type")]
    pub policy_type: PolicyType,
    /// Conditions that trigger this rule.
    pub conditions: HashMap<String, serde_json::Value>,
    /// Actions to take when conditions are met.
    pub actions: Vec<String>,
    /// Human-readable description of the rule.
    pub description: String,
    /// Evaluation priority (higher = evaluated first).
    #[serde(default)]
    pub priority: u32,
}

impl PolicyRule {
    /// Creates a new policy rule with default priority.
    pub fn new(
        id: String,
        policy_type: PolicyType,
        conditions: HashMap<String, serde_json::Value>,
        actions: Vec<String>,
        description: String,
    ) -> DioResult<Self> {
        Self::with_priority(id, policy_type, conditions, actions, description, 0)
    }

    /// Creates a new policy rule with an explicit priority.
    pub fn with_priority(
        id: String,
        policy_type: PolicyType,
        conditions: HashMap<String, serde_json::Value>,
        actions: Vec<String>,
        description: String,
        priority: u32,
    ) -> DioResult<Self> {
        let rule = Self {
            id,
            policy_type,
            conditions,
            actions,
            description,
            priority,
        };
        rule.validate()?;
        Ok(rule)
    }

    /// Validates a rule, including instances created through deserialization.
    pub fn validate(&self) -> DioResult<()> {
        if self.id.trim().is_empty()
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(DioError::Validation(format!(
                "Policy ID '{}' is invalid",
                self.id
            )));
        }
        if self.conditions.is_empty() {
            return Err(DioError::Validation("Policy must have conditions".into()));
        }
        if self.actions.is_empty() {
            return Err(DioError::Validation(
                "Policy must have at least one action".into(),
            ));
        }

        let expected_action = match self.policy_type {
            PolicyType::ModelAccess
            | PolicyType::ToolAccess
            | PolicyType::DataEgress
            | PolicyType::SideEffects => "allow",
            PolicyType::ResourceLimits
            | PolicyType::RetryBehavior
            | PolicyType::CostCeiling
            | PolicyType::HumanApproval => "deny",
        };
        let mut actions = HashSet::new();
        for action in &self.actions {
            if action != expected_action || !actions.insert(action.as_str()) {
                return Err(DioError::Validation(format!(
                    "Policy '{}' requires exactly the '{}' action",
                    self.id, expected_action
                )));
            }
        }

        let validate_string_array = |key: &str| -> DioResult<()> {
            let Some(values) = self.conditions.get(key).and_then(|v| v.as_array()) else {
                return Err(DioError::Validation(format!(
                    "Policy '{}' requires '{}' array",
                    self.id, key
                )));
            };
            if values
                .iter()
                .any(|value| value.as_str().is_none_or(|text| text.trim().is_empty()))
            {
                return Err(DioError::Validation(format!(
                    "Policy '{}' field '{}' must contain only non-empty strings",
                    self.id, key
                )));
            }
            Ok(())
        };

        match self.policy_type {
            PolicyType::ModelAccess => validate_string_array("allowed_models")?,
            PolicyType::ToolAccess => validate_string_array("allowed_tools")?,
            PolicyType::CostCeiling => {
                let Some(max_cost) = self.conditions.get("max_cost").and_then(|v| v.as_f64())
                else {
                    return Err(DioError::Validation(
                        "COST_CEILING requires numeric 'max_cost'".into(),
                    ));
                };
                if !max_cost.is_finite() || max_cost < 0.0 {
                    return Err(DioError::Validation(
                        "COST_CEILING 'max_cost' must be finite and non-negative".into(),
                    ));
                }
            }
            PolicyType::ResourceLimits => {
                let limit_keys = ["max_nodes", "max_tokens", "max_time_seconds", "max_retries"];
                if !limit_keys
                    .iter()
                    .any(|key| self.conditions.contains_key(*key))
                {
                    return Err(DioError::Validation(
                        "RESOURCE_LIMITS requires at least one limit".into(),
                    ));
                }
                for key in limit_keys {
                    if self
                        .conditions
                        .get(key)
                        .is_some_and(|value| value.as_u64().is_none())
                    {
                        return Err(DioError::Validation(format!(
                            "RESOURCE_LIMITS '{}' must be a non-negative integer",
                            key
                        )));
                    }
                }
            }
            PolicyType::DataEgress => validate_string_array("allowed_domains")?,
            PolicyType::RetryBehavior => {
                if self
                    .conditions
                    .get("max_retries")
                    .and_then(|value| value.as_u64())
                    .is_none()
                {
                    return Err(DioError::Validation(
                        "RETRY_BEHAVIOR requires non-negative integer 'max_retries'".into(),
                    ));
                }
            }
            PolicyType::SideEffects => validate_string_array("allowed_side_effects")?,
            PolicyType::HumanApproval => {
                if self
                    .conditions
                    .get("required")
                    .is_some_and(|value| value.as_bool().is_none())
                {
                    return Err(DioError::Validation(
                        "HUMAN_APPROVAL 'required' must be boolean".into(),
                    ));
                }
                if self.conditions.contains_key("approved_graph_hashes") {
                    validate_string_array("approved_graph_hashes")?;
                    let hashes = self.conditions["approved_graph_hashes"]
                        .as_array()
                        .expect("validated array");
                    if hashes.iter().any(|value| {
                        let hash = value.as_str().expect("validated string");
                        hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                    }) {
                        return Err(DioError::Validation(
                            "HUMAN_APPROVAL graph hashes must be SHA-256 hex strings".into(),
                        ));
                    }
                }
            }
        }

        Ok(())
    }
}

// =============================================================================
// DETERMINISM TRACKER - Sorted vectors for deterministic hashing
// =============================================================================

/// Tracks and classifies determinism characteristics across executed nodes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeterminismTracker {
    deterministic: Vec<String>,
    bounded_nondeterministic: Vec<String>,
    external_nondeterministic: Vec<String>,
}

impl DeterminismTracker {
    /// Creates a new empty determinism tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a node's determinism classification.
    pub fn record(&mut self, node_id: String, determinism: Determinism) {
        let list = match determinism {
            Determinism::Deterministic => &mut self.deterministic,
            Determinism::BoundedNondeterministic => &mut self.bounded_nondeterministic,
            Determinism::ExternalNondeterministic => &mut self.external_nondeterministic,
        };
        if !list.contains(&node_id) {
            list.push(node_id);
        }
    }

    /// Returns the list of fully deterministic nodes.
    pub fn deterministic_nodes(&self) -> &[String] {
        &self.deterministic
    }

    /// Returns the list of bounded nondeterministic nodes.
    pub fn bounded_nodes(&self) -> &[String] {
        &self.bounded_nondeterministic
    }

    /// Returns the list of external nondeterministic nodes.
    pub fn external_nodes(&self) -> &[String] {
        &self.external_nondeterministic
    }

    /// Deterministic hash: sorts all lists before hashing
    pub fn hash(&self) -> String {
        let mut det = self.deterministic.clone();
        let mut bounded = self.bounded_nondeterministic.clone();
        let mut external = self.external_nondeterministic.clone();
        det.sort();
        bounded.sort();
        external.sort();

        let canonical = serde_json::json!({
            "deterministic": det,
            "bounded_nondeterministic": bounded,
            "external_nondeterministic": external
        });

        let mut hasher = Sha256::new();
        hasher.update(serde_json::to_vec(&canonical).unwrap_or_default());
        format!("{:x}", hasher.finalize())
    }
}

// =============================================================================
// TRANSCRIPT - Chain-hashed entries for tamper evidence
// =============================================================================

/// A single tamper-evident log entry in the execution transcript.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TranscriptEntry {
    /// The type of event recorded.
    pub entry_type: EntryType,
    /// Unix timestamp when the entry was created.
    pub timestamp: u64,
    /// Monotonically increasing sequence number.
    pub sequence: u64,
    /// Event-specific payload data.
    pub data: HashMap<String, serde_json::Value>,
    /// Hash of the previous entry, forming a chain.
    pub prev_hash: String,
}

impl TranscriptEntry {
    fn hash(&self) -> String {
        let canonical = serde_json::json!({
            "entry_type": self.entry_type.to_string(),
            "timestamp": self.timestamp,
            "sequence": self.sequence,
            "data": ExecutionGraph::sorted_map(&self.data),
            "prev_hash": self.prev_hash
        });
        let mut hasher = Sha256::new();
        hasher.update(serde_json::to_vec(&canonical).unwrap_or_default());
        format!("{:x}", hasher.finalize())
    }
}

/// An append-only, cryptographically verifiable execution log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionTranscript {
    /// Unique identifier for this execution run.
    pub execution_id: String,
    /// Hash of the graph that was executed.
    pub graph_hash: String,
    /// Unix timestamp when the transcript was created.
    pub created_at: u64,
    entries: Vec<TranscriptEntry>,
    next_sequence: u64,
    chain_head: String,
    /// Cryptographic signature of the transcript (optional).
    #[serde(default)]
    pub signature: Option<String>,
    /// Hash representing the determinism classification of executed nodes.
    #[serde(default)]
    pub determinism_hash: Option<String>,
    /// Hash of the immutable policy snapshot used for this run.
    #[serde(default)]
    pub policy_hash: Option<String>,
}

impl ExecutionTranscript {
    /// Creates a new empty transcript.
    pub fn new(execution_id: String, graph_hash: String, timestamp: u64) -> Self {
        Self {
            execution_id,
            graph_hash,
            created_at: timestamp,
            entries: Vec::new(),
            next_sequence: 0,
            chain_head: "genesis".into(),
            signature: None,
            determinism_hash: None,
            policy_hash: None,
        }
    }

    /// Appends a new entry to the transcript chain.
    pub fn add_entry(&mut self, entry_type: EntryType, data: HashMap<String, serde_json::Value>) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // The wall clock is not monotonic. An appended entry must never predate
        // the transcript or its previous entry, or the transcript would fail
        // its own integrity verification.
        let timestamp = self
            .entries
            .last()
            .map_or(now, |previous| now.max(previous.timestamp))
            .max(self.created_at);

        let entry = TranscriptEntry {
            entry_type,
            timestamp,
            sequence: self.next_sequence,
            data,
            prev_hash: self.chain_head.clone(),
        };

        self.chain_head = entry.hash();
        self.next_sequence += 1;
        self.entries.push(entry);
        self.signature = None;
    }

    /// Returns a slice of all transcript entries.
    pub fn entries(&self) -> &[TranscriptEntry] {
        &self.entries
    }

    /// Verify: sequence continuity, timestamp ordering, chain integrity
    pub fn verify_integrity(&self) -> DioResult<()> {
        if self.entries.is_empty() {
            if self.next_sequence != 0 || self.chain_head != "genesis" {
                return Err(DioError::Integrity(
                    "Empty transcript has inconsistent chain state".into(),
                ));
            }
            return Ok(());
        }
        if self.next_sequence != self.entries.len() as u64 {
            return Err(DioError::Integrity(format!(
                "Next sequence mismatch: expected {}, got {}",
                self.entries.len(),
                self.next_sequence
            )));
        }

        let mut expected_prev = "genesis".to_string();

        for (i, entry) in self.entries.iter().enumerate() {
            // Sequence check
            if entry.sequence != i as u64 {
                return Err(DioError::Integrity(format!(
                    "Sequence gap at {}: expected {}, got {}",
                    i, i, entry.sequence
                )));
            }

            // Timestamp ordering (allow equal)
            if i > 0 && entry.timestamp < self.entries[i - 1].timestamp {
                return Err(DioError::Integrity(format!(
                    "Timestamp regression at sequence {}",
                    i
                )));
            }
            if entry.timestamp < self.created_at {
                return Err(DioError::Integrity(format!(
                    "Entry timestamp predates transcript at sequence {}",
                    i
                )));
            }

            // Chain hash
            if entry.prev_hash != expected_prev {
                return Err(DioError::Integrity(format!(
                    "Chain hash mismatch at sequence {}",
                    i
                )));
            }
            expected_prev = entry.hash();
        }

        if expected_prev != self.chain_head {
            return Err(DioError::Integrity("Chain head mismatch".into()));
        }

        Ok(())
    }

    /// Returns all entries matching a specific type.
    pub fn get_entries_by_type(&self, entry_type: EntryType) -> Vec<&TranscriptEntry> {
        self.entries
            .iter()
            .filter(|e| e.entry_type == entry_type)
            .collect()
    }

    /// Computes the cryptographic hash of the transcript state.
    pub fn hash(&self) -> String {
        let canonical = serde_json::json!({
            "execution_id": self.execution_id,
            "graph_hash": self.graph_hash,
            "created_at": self.created_at,
            "next_sequence": self.next_sequence,
            "chain_head": self.chain_head,
            "determinism_hash": self.determinism_hash,
            "policy_hash": self.policy_hash,
        });
        let mut hasher = Sha256::new();
        hasher.update(
            serde_json::to_vec(&canonical).expect("transcript state contains only JSON values"),
        );
        format!("{:x}", hasher.finalize())
    }

    /// Signs the transcript with the provided HMAC key.
    pub fn sign(&mut self, key: &[u8]) {
        use hmac::{Hmac, Mac};
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(key).expect("valid key");
        mac.update(self.hash().as_bytes());
        self.signature = Some(format!("{:x}", mac.finalize().into_bytes()));
    }

    /// Verifies the transcript signature against the provided HMAC key.
    pub fn verify_signature(&self, key: &[u8]) -> bool {
        let Some(sig) = &self.signature else {
            return false;
        };
        if self.verify_integrity().is_err() || sig.len() != 64 {
            return false;
        }
        let mut expected = [0_u8; 32];
        for (index, chunk) in sig.as_bytes().chunks_exact(2).enumerate() {
            let Some(high) = Self::hex_nibble(chunk[0]) else {
                return false;
            };
            let Some(low) = Self::hex_nibble(chunk[1]) else {
                return false;
            };
            expected[index] = (high << 4) | low;
        }
        use hmac::{Hmac, Mac};
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(key).expect("valid key");
        mac.update(self.hash().as_bytes());
        mac.verify_slice(&expected).is_ok()
    }

    fn hex_nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
}

// =============================================================================
// EXECUTION CONTEXT
// =============================================================================

/// Runtime state container for a single execution workflow.
#[derive(Debug)]
pub struct ExecutionContext {
    /// Unique execution identifier.
    pub execution_id: String,
    /// The workflow being executed.
    pub graph: ExecutionGraph,
    /// The tamper-evident execution log.
    pub transcript: ExecutionTranscript,
    /// Tracks determinism classifications of nodes.
    pub determinism_tracker: DeterminismTracker,
    /// Unix timestamp when execution started.
    pub start_time: u64,
    /// Current lifecycle status.
    pub status: ExecutionStatus,
    /// Error message if execution failed.
    pub error: Option<String>,
    node_results: HashMap<String, serde_json::Value>,
    policy_snapshot: PolicyEngine,
    policy_hash: String,
}

// =============================================================================
// POLICY ENGINE
// =============================================================================

/// Evaluates governance rules against graphs and nodes.
#[derive(Debug, Default, Clone)]
pub struct PolicyEngine {
    rules: Vec<PolicyRule>,
}

impl PolicyEngine {
    /// Creates a new empty policy engine.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a policy rule by ID and sorts by priority.
    pub fn add_rule(&mut self, rule: PolicyRule) {
        if let Some(existing) = self
            .rules
            .iter_mut()
            .find(|existing| existing.id == rule.id)
        {
            *existing = rule;
        } else {
            self.rules.push(rule);
        }
        self.rules.sort_by(|left, right| {
            right
                .priority
                .cmp(&left.priority)
                .then_with(|| left.id.cmp(&right.id))
        });
    }

    /// Validates and adds a policy rule.
    pub fn try_add_rule(&mut self, rule: PolicyRule) -> DioResult<()> {
        rule.validate()?;
        if self.rules.iter().any(|existing| existing.id == rule.id) {
            return Err(DioError::Validation(format!(
                "Duplicate policy ID: {}",
                rule.id
            )));
        }
        self.add_rule(rule);
        Ok(())
    }

    /// Returns a slice of all registered rules.
    pub fn rules(&self) -> &[PolicyRule] {
        &self.rules
    }

    /// Validates the complete policy set at an enforcement boundary.
    pub fn validate(&self) -> DioResult<()> {
        let mut ids = HashSet::new();
        for rule in &self.rules {
            rule.validate()?;
            if !ids.insert(rule.id.as_str()) {
                return Err(DioError::Validation(format!(
                    "Duplicate policy ID: {}",
                    rule.id
                )));
            }
        }
        Ok(())
    }

    /// Computes a deterministic hash of the complete policy set.
    pub fn hash(&self) -> DioResult<String> {
        self.validate()?;
        let mut rules = self.rules.clone();
        rules.sort_by(|left, right| {
            right
                .priority
                .cmp(&left.priority)
                .then_with(|| left.id.cmp(&right.id))
        });
        let canonical: Vec<_> = rules
            .iter()
            .map(|rule| {
                serde_json::json!({
                    "id": rule.id,
                    "type": rule.policy_type.to_string(),
                    "conditions": ExecutionGraph::sorted_map(&rule.conditions),
                    "actions": rule.actions,
                    "description": rule.description,
                    "priority": rule.priority,
                })
            })
            .collect();
        let bytes = serde_json::to_vec(&canonical)
            .map_err(|error| DioError::Integrity(format!("Policy hashing failed: {}", error)))?;
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        Ok(format!("{:x}", hasher.finalize()))
    }

    /// Enforces graph-level policies before execution begins.
    pub fn enforce_graph(
        &self,
        graph: &ExecutionGraph,
        transcript: &mut ExecutionTranscript,
    ) -> DioResult<()> {
        self.validate()?;
        graph.validate()?;

        for rule in &self.rules {
            match rule.policy_type {
                PolicyType::ResourceLimits => {
                    if let Some(max) = rule.conditions.get("max_nodes").and_then(|v| v.as_u64()) {
                        if graph.nodes.len() as u64 > max {
                            return self.violation(
                                rule,
                                transcript,
                                format!("Graph has {} nodes, max is {}", graph.nodes.len(), max),
                            );
                        }
                    }

                    if let Some(max) = rule.conditions.get("max_tokens").and_then(|v| v.as_u64()) {
                        let mut total = 0_u64;
                        for node in &graph.nodes {
                            let actual = node.data.get("tokens").and_then(|value| value.as_u64());
                            if node.node_type == NodeType::ModelCall && actual.is_none() {
                                return self.violation(
                                    rule,
                                    transcript,
                                    format!("Node '{}' must declare token usage", node.id),
                                );
                            }
                            if let Some(actual) = actual {
                                let Some(next) = total.checked_add(actual) else {
                                    return self.violation(
                                        rule,
                                        transcript,
                                        "Total token usage overflowed".into(),
                                    );
                                };
                                total = next;
                            }
                        }
                        if total > max {
                            return self.violation(
                                rule,
                                transcript,
                                format!("Total tokens {} exceeds max {}", total, max),
                            );
                        }
                    }

                    if let Some(max) = rule
                        .conditions
                        .get("max_time_seconds")
                        .and_then(|v| v.as_u64())
                    {
                        let mut total = 0_u64;
                        for node in &graph.nodes {
                            let Some(actual) = node
                                .data
                                .get("time_seconds")
                                .and_then(|value| value.as_u64())
                            else {
                                return self.violation(
                                    rule,
                                    transcript,
                                    format!("Node '{}' must declare execution time", node.id),
                                );
                            };
                            let Some(next) = total.checked_add(actual) else {
                                return self.violation(
                                    rule,
                                    transcript,
                                    "Total execution time overflowed".into(),
                                );
                            };
                            total = next;
                        }
                        if total > max {
                            return self.violation(
                                rule,
                                transcript,
                                format!("Total time {} exceeds max {}", total, max),
                            );
                        }
                    }

                    if let Some(max) = rule.conditions.get("max_retries").and_then(|v| v.as_u64()) {
                        let mut total = 0_u64;
                        // Retry nodes must declare a count. A count declared by
                        // any other node is limited per node, so it belongs in
                        // the total as well.
                        for node in &graph.nodes {
                            let actual = node
                                .data
                                .get("retry_count")
                                .and_then(|value| value.as_u64());
                            if node.node_type == NodeType::Retry && actual.is_none() {
                                return self.violation(
                                    rule,
                                    transcript,
                                    format!("Retry node '{}' must declare retry_count", node.id),
                                );
                            }
                            if let Some(actual) = actual {
                                let Some(next) = total.checked_add(actual) else {
                                    return self.violation(
                                        rule,
                                        transcript,
                                        "Total retry count overflowed".into(),
                                    );
                                };
                                total = next;
                            }
                        }
                        if total > max {
                            return self.violation(
                                rule,
                                transcript,
                                format!("Total retries {} exceeds max {}", total, max),
                            );
                        }
                    }

                    self.decision(rule, transcript, "graph", None);
                }
                PolicyType::CostCeiling => {
                    let max = rule.conditions["max_cost"]
                        .as_f64()
                        .expect("validated max_cost");
                    let mut node_total = 0.0_f64;
                    let mut compensation = 0.0_f64;
                    let mut nodes: Vec<_> = graph.nodes.iter().collect();
                    nodes.sort_by(|left, right| left.id.cmp(&right.id));
                    for node in nodes {
                        let declared = ["cost", "estimated_cost"]
                            .iter()
                            .filter_map(|key| node.data.get(*key).and_then(|value| value.as_f64()))
                            .fold(None, |current: Option<f64>, value| {
                                Some(current.map_or(value, |prior| prior.max(value)))
                            });
                        let Some(declared) = declared else {
                            return self.violation(
                                rule,
                                transcript,
                                format!("Node '{}' must declare a non-negative cost", node.id),
                            );
                        };
                        // Neumaier summation preserves small positive costs that
                        // ordinary f64 addition can otherwise round away.
                        let next = node_total + declared;
                        compensation += if node_total.abs() >= declared.abs() {
                            (node_total - next) + declared
                        } else {
                            (declared - next) + node_total
                        };
                        node_total = next;
                        if !node_total.is_finite() || !compensation.is_finite() {
                            return self.violation(
                                rule,
                                transcript,
                                "Total declared cost overflowed".into(),
                            );
                        }
                    }
                    let combined = node_total + compensation;
                    let compensation_virtual = combined - node_total;
                    let residual = (node_total - (combined - compensation_virtual))
                        + (compensation - compensation_virtual);
                    node_total = if residual > 0.0 {
                        f64::from_bits(combined.to_bits() + 1)
                    } else {
                        combined
                    };
                    if !node_total.is_finite() {
                        return self.violation(
                            rule,
                            transcript,
                            "Total declared cost overflowed".into(),
                        );
                    }

                    let graph_cost = ["cost", "estimated_cost"]
                        .iter()
                        .filter_map(|key| graph.metadata.get(*key).and_then(|value| value.as_f64()))
                        .fold(None, |current: Option<f64>, value| {
                            Some(current.map_or(value, |prior| prior.max(value)))
                        })
                        .unwrap_or(0.0);
                    let estimated_cost = node_total.max(graph_cost);
                    if estimated_cost > max {
                        return self.violation(
                            rule,
                            transcript,
                            format!("Estimated cost {} exceeds max {}", estimated_cost, max),
                        );
                    }
                    self.decision(rule, transcript, "graph", None);
                }
                PolicyType::HumanApproval => {
                    let required = rule
                        .conditions
                        .get("required")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let graph_hash = graph.hash();
                    let approved = rule
                        .conditions
                        .get("approved_graph_hashes")
                        .and_then(|value| value.as_array())
                        .is_some_and(|hashes| {
                            hashes
                                .iter()
                                .any(|value| value.as_str() == Some(graph_hash.as_str()))
                        });
                    if required && !approved {
                        return self.violation(
                            rule,
                            transcript,
                            format!("Graph hash '{}' has no trusted human approval", graph_hash),
                        );
                    }
                    self.decision(rule, transcript, "graph", None);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Enforces node-level policies before a node executes.
    pub fn enforce_node(
        &self,
        node: &GraphNode,
        transcript: &mut ExecutionTranscript,
    ) -> DioResult<()> {
        self.validate()?;
        node.validate()?;

        let governed_access = match node.node_type {
            NodeType::ModelCall => Some((PolicyType::ModelAccess, "model_name", "model")),
            NodeType::ToolCall => Some((PolicyType::ToolAccess, "tool_name", "tool")),
            NodeType::SideEffect => Some((PolicyType::SideEffects, "effect_type", "side effect")),
            _ => None,
        };
        let governed_value = if let Some((policy_type, key, label)) = governed_access {
            let Some(value) = node.data.get(key).and_then(|value| value.as_str()) else {
                return self.default_violation(
                    policy_type,
                    transcript,
                    format!("Node '{}' must declare its {}", node.id, label),
                    Some(&node.id),
                );
            };
            if value.trim().is_empty() {
                return self.default_violation(
                    policy_type,
                    transcript,
                    format!("Node '{}' has an empty {}", node.id, label),
                    Some(&node.id),
                );
            }
            Some(value)
        } else {
            None
        };
        let mut explicitly_authorized = false;

        for rule in &self.rules {
            match rule.policy_type {
                PolicyType::ModelAccess if node.node_type == NodeType::ModelCall => {
                    let model = governed_value.expect("validated model name");
                    let allowed = rule.conditions["allowed_models"]
                        .as_array()
                        .expect("validated allowed_models");
                    if !allowed.iter().any(|v| v.as_str() == Some(model)) {
                        return self.violation(
                            rule,
                            transcript,
                            format!("Model '{}' not allowed", model),
                        );
                    }
                    explicitly_authorized = true;
                    self.decision(rule, transcript, "node", Some(&node.id));
                }
                PolicyType::ToolAccess if node.node_type == NodeType::ToolCall => {
                    let tool = governed_value.expect("validated tool name");
                    let allowed = rule.conditions["allowed_tools"]
                        .as_array()
                        .expect("validated allowed_tools");
                    if !allowed.iter().any(|v| v.as_str() == Some(tool)) {
                        return self.violation(
                            rule,
                            transcript,
                            format!("Tool '{}' not allowed", tool),
                        );
                    }
                    explicitly_authorized = true;
                    self.decision(rule, transcript, "node", Some(&node.id));
                }
                PolicyType::ResourceLimits => {
                    for (node_key, limit_key) in [
                        ("tokens", "max_tokens"),
                        ("time_seconds", "max_time_seconds"),
                        ("retry_count", "max_retries"),
                    ] {
                        let Some(max) = rule.conditions.get(limit_key).and_then(|v| v.as_u64())
                        else {
                            continue;
                        };
                        let field_required = match node_key {
                            "tokens" => node.node_type == NodeType::ModelCall,
                            "time_seconds" => true,
                            "retry_count" => node.node_type == NodeType::Retry,
                            _ => false,
                        };
                        let actual = node.data.get(node_key).and_then(|v| v.as_u64());
                        if field_required && actual.is_none() {
                            return self.violation(
                                rule,
                                transcript,
                                format!("Node '{}' must declare '{}'", node.id, node_key),
                            );
                        }
                        if actual.is_some_and(|actual| actual > max) {
                            return self.violation(
                                rule,
                                transcript,
                                format!(
                                    "{} {} exceeds max {}",
                                    node_key,
                                    actual.expect("present actual"),
                                    max
                                ),
                            );
                        }
                    }
                    self.decision(rule, transcript, "node", Some(&node.id));
                }
                PolicyType::DataEgress => {
                    // Model, tool and side-effect nodes must declare where
                    // their data goes. Any other node that declares an egress
                    // domain is held to the same allow-list.
                    let declared = node
                        .data
                        .get("egress_domain")
                        .and_then(|value| value.as_str());
                    let egress_required = matches!(
                        node.node_type,
                        NodeType::ModelCall | NodeType::ToolCall | NodeType::SideEffect
                    );
                    if egress_required && declared.is_none() {
                        return self.violation(
                            rule,
                            transcript,
                            format!("Node '{}' must declare egress_domain", node.id),
                        );
                    }
                    if let Some(domain) = declared {
                        let allowed = rule.conditions["allowed_domains"]
                            .as_array()
                            .expect("validated allowed_domains");
                        if !allowed.iter().any(|v| v.as_str() == Some(domain)) {
                            return self.violation(
                                rule,
                                transcript,
                                format!("Egress domain '{}' not allowed", domain),
                            );
                        }
                        self.decision(rule, transcript, "node", Some(&node.id));
                    }
                }
                PolicyType::RetryBehavior if node.node_type == NodeType::Retry => {
                    let max = rule.conditions["max_retries"]
                        .as_u64()
                        .expect("validated max_retries");
                    let Some(actual) = node
                        .data
                        .get("retry_count")
                        .and_then(|value| value.as_u64())
                    else {
                        return self.violation(
                            rule,
                            transcript,
                            format!("Retry node '{}' must declare retry_count", node.id),
                        );
                    };
                    if actual > max {
                        return self.violation(
                            rule,
                            transcript,
                            format!("Retry count {} exceeds max {}", actual, max),
                        );
                    }
                    self.decision(rule, transcript, "node", Some(&node.id));
                }
                PolicyType::SideEffects if node.node_type == NodeType::SideEffect => {
                    let effect = governed_value.expect("validated side effect type");
                    let allowed = rule.conditions["allowed_side_effects"]
                        .as_array()
                        .expect("validated allowed_side_effects");
                    if !allowed.iter().any(|v| v.as_str() == Some(effect)) {
                        return self.violation(
                            rule,
                            transcript,
                            format!("Side effect '{}' not allowed", effect),
                        );
                    }
                    explicitly_authorized = true;
                    self.decision(rule, transcript, "node", Some(&node.id));
                }
                _ => {}
            }
        }

        if let Some((policy_type, _, label)) = governed_access {
            if !explicitly_authorized {
                return self.default_violation(
                    policy_type,
                    transcript,
                    format!("Node '{}' has no explicit {} authorization", node.id, label),
                    Some(&node.id),
                );
            }
        }
        Ok(())
    }

    fn decision(
        &self,
        rule: &PolicyRule,
        transcript: &mut ExecutionTranscript,
        scope: &str,
        node_id: Option<&str>,
    ) {
        let mut data = HashMap::new();
        data.insert(
            "policy_id".into(),
            serde_json::Value::String(rule.id.clone()),
        );
        data.insert(
            "policy_type".into(),
            serde_json::Value::String(rule.policy_type.to_string()),
        );
        data.insert(
            "outcome".into(),
            serde_json::Value::String("authorized".into()),
        );
        data.insert("scope".into(), serde_json::Value::String(scope.to_string()));
        if let Some(node_id) = node_id {
            data.insert(
                "node_id".into(),
                serde_json::Value::String(node_id.to_string()),
            );
        }
        transcript.add_entry(EntryType::PolicyDecision, data);
    }

    fn default_violation(
        &self,
        policy_type: PolicyType,
        transcript: &mut ExecutionTranscript,
        message: String,
        node_id: Option<&str>,
    ) -> DioResult<()> {
        let mut data = HashMap::new();
        data.insert(
            "policy_id".into(),
            serde_json::Value::String("default_deny".into()),
        );
        data.insert(
            "policy_type".into(),
            serde_json::Value::String(policy_type.to_string()),
        );
        data.insert("message".into(), serde_json::Value::String(message.clone()));
        if let Some(node_id) = node_id {
            data.insert(
                "node_id".into(),
                serde_json::Value::String(node_id.to_string()),
            );
        }
        transcript.add_entry(EntryType::PolicyViolation, data);

        let mut details = HashMap::new();
        if let Some(node_id) = node_id {
            details.insert(
                "node_id".into(),
                serde_json::Value::String(node_id.to_string()),
            );
        }
        Err(DioError::PolicyViolation {
            message,
            policy_type,
            details,
        })
    }

    fn violation(
        &self,
        rule: &PolicyRule,
        transcript: &mut ExecutionTranscript,
        message: String,
    ) -> DioResult<()> {
        let mut data = HashMap::new();
        data.insert(
            "policy_id".into(),
            serde_json::Value::String(rule.id.clone()),
        );
        data.insert(
            "policy_type".into(),
            serde_json::Value::String(rule.policy_type.to_string()),
        );
        data.insert("message".into(), serde_json::Value::String(message.clone()));

        transcript.add_entry(EntryType::PolicyViolation, data);

        Err(DioError::PolicyViolation {
            message,
            policy_type: rule.policy_type,
            details: HashMap::new(),
        })
    }
}

// =============================================================================
// INTELLIGENCE ORCHESTRATOR - Thread-safe execution engine
// =============================================================================

/// Thread-safe orchestrator for deterministic intelligence execution.
pub struct IntelligenceOrchestrator {
    policy_engine: Arc<RwLock<PolicyEngine>>,
    executions: Arc<RwLock<HashMap<String, ExecutionContext>>>,
    max_cached: usize,
}

impl IntelligenceOrchestrator {
    /// Create a new orchestrator with the given policy engine and cache limit.
    pub fn new(policy_engine: PolicyEngine, max_cached: usize) -> Self {
        Self {
            policy_engine: Arc::new(RwLock::new(policy_engine)),
            executions: Arc::new(RwLock::new(HashMap::new())),
            max_cached,
        }
    }

    /// Submit an execution graph for processing. Returns execution ID.
    pub fn submit_graph(&self, graph: ExecutionGraph) -> DioResult<String> {
        graph.validate()?;
        if self.max_cached == 0 {
            return Err(DioError::State(
                "Execution cache capacity must be greater than zero".into(),
            ));
        }

        let (policy_snapshot, policy_hash) = {
            let engine = self.policy_engine.read();
            engine.validate()?;
            (engine.clone(), engine.hash()?)
        };

        let execution_id = uuid::Uuid::new_v4().to_string();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let graph_hash = graph.hash();
        let mut transcript =
            ExecutionTranscript::new(execution_id.clone(), graph_hash.clone(), timestamp);
        transcript.policy_hash = Some(policy_hash.clone());

        // Record submission
        let mut data = HashMap::new();
        data.insert("graph_hash".into(), serde_json::Value::String(graph_hash));
        data.insert(
            "submission_policy_hash".into(),
            serde_json::Value::String(policy_hash.clone()),
        );
        transcript.add_entry(EntryType::Submission, data);

        let context = ExecutionContext {
            execution_id: execution_id.clone(),
            graph,
            transcript,
            determinism_tracker: DeterminismTracker::new(),
            start_time: timestamp,
            status: ExecutionStatus::Pending,
            error: None,
            node_results: HashMap::new(),
            policy_snapshot,
            policy_hash,
        };

        // Enforce cache capacity without evicting active work.
        let mut executions = self.executions.write();
        while executions.len() >= self.max_cached {
            let to_remove: Option<String> = executions
                .iter()
                .filter(|(_, ctx)| {
                    ctx.status == ExecutionStatus::Completed
                        || ctx.status == ExecutionStatus::Failed
                })
                .min_by(|(left_id, left), (right_id, right)| {
                    left.start_time
                        .cmp(&right.start_time)
                        .then_with(|| left_id.cmp(right_id))
                })
                .map(|(id, _)| id.clone());

            if let Some(id) = to_remove {
                executions.remove(&id);
            } else {
                return Err(DioError::State(format!(
                    "Execution cache is full (capacity {})",
                    self.max_cached
                )));
            }
        }

        executions.insert(execution_id.clone(), context);
        Ok(execution_id)
    }

    /// Execute a previously submitted graph. Returns the execution transcript.
    pub fn execute(&self, execution_id: &str) -> DioResult<ExecutionTranscript> {
        // Claim the execution and bind the current policy set atomically. Policies
        // added after submission but before execution must govern the run, while
        // changes after this point cannot produce a mixed-policy execution.
        let policy_snapshot = {
            let policy_engine = self.policy_engine.read();
            policy_engine.validate()?;
            let snapshot = policy_engine.clone();
            let policy_hash = policy_engine.hash()?;
            let mut executions = self.executions.write();
            let ctx = executions.get_mut(execution_id).ok_or_else(|| {
                DioError::State(format!("Unknown execution ID: {}", execution_id))
            })?;
            if ctx.status != ExecutionStatus::Pending {
                return Err(DioError::State(format!(
                    "Execution {} is {:?}, expected Pending",
                    execution_id, ctx.status
                )));
            }
            ctx.status = ExecutionStatus::Running;
            ctx.policy_snapshot = snapshot.clone();
            ctx.policy_hash = policy_hash.clone();
            ctx.transcript.policy_hash = Some(policy_hash.clone());

            let mut data = HashMap::new();
            data.insert(
                "policy_id".into(),
                serde_json::Value::String("execution_snapshot".into()),
            );
            data.insert(
                "outcome".into(),
                serde_json::Value::String("snapshot_bound".into()),
            );
            data.insert(
                "scope".into(),
                serde_json::Value::String("execution".into()),
            );
            data.insert("policy_hash".into(), serde_json::Value::String(policy_hash));
            ctx.transcript.add_entry(EntryType::PolicyDecision, data);
            snapshot
        };

        // Enforce graph-level policies
        {
            let mut executions = self.executions.write();
            let ctx = executions.get_mut(execution_id).unwrap();

            if let Err(e) = policy_snapshot.enforce_graph(&ctx.graph, &mut ctx.transcript) {
                ctx.status = ExecutionStatus::Failed;
                ctx.error = Some(e.to_string());

                let mut data = HashMap::new();
                data.insert("error".into(), serde_json::Value::String(e.to_string()));
                ctx.transcript.add_entry(EntryType::Failure, data);
                ctx.transcript.determinism_hash = Some(ctx.determinism_tracker.hash());
                return Err(e);
            }
        }

        // Execute nodes in topological order
        if let Err(e) = self.execute_topologically(execution_id) {
            let mut executions = self.executions.write();
            if let Some(ctx) = executions.get_mut(execution_id) {
                ctx.status = ExecutionStatus::Failed;
                ctx.error = Some(e.to_string());
                let mut data = HashMap::new();
                data.insert("error".into(), serde_json::Value::String(e.to_string()));
                ctx.transcript.add_entry(EntryType::Failure, data);
                ctx.transcript.determinism_hash = Some(ctx.determinism_tracker.hash());
            }
            return Err(e);
        }

        // Finalize execution
        let mut executions = self.executions.write();
        let ctx = executions.get_mut(execution_id).unwrap();
        ctx.status = ExecutionStatus::Completed;

        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_sub(ctx.start_time);

        let mut data = HashMap::new();
        data.insert(
            "status".into(),
            serde_json::Value::String("completed".into()),
        );
        data.insert(
            "duration_seconds".into(),
            serde_json::Value::Number(duration.into()),
        );
        ctx.transcript.add_entry(EntryType::Completion, data);

        // Persist determinism hash
        ctx.transcript.determinism_hash = Some(ctx.determinism_tracker.hash());

        Ok(ctx.transcript.clone())
    }

    fn execute_topologically(&self, execution_id: &str) -> DioResult<()> {
        let order = {
            let executions = self.executions.read();
            let ctx = executions.get(execution_id).unwrap();
            self.topological_order(&ctx.graph)?
        };

        for node_id in order {
            self.execute_node(execution_id, &node_id)?;
        }
        Ok(())
    }

    fn topological_order(&self, graph: &ExecutionGraph) -> DioResult<Vec<String>> {
        let mut in_degree: HashMap<&str, usize> = HashMap::new();
        let mut dependents: HashMap<&str, Vec<&str>> = HashMap::new();

        for node in &graph.nodes {
            in_degree.insert(&node.id, node.dependencies.len());
            dependents.entry(&node.id).or_default();
            for dep in &node.dependencies {
                dependents.entry(dep.as_str()).or_default().push(&node.id);
            }
        }

        // Collect nodes with no dependencies, sort for determinism
        let mut ready: Vec<&str> = in_degree
            .iter()
            .filter(|(_, &deg)| deg == 0)
            .map(|(&id, _)| id)
            .collect();
        ready.sort();

        let mut queue: VecDeque<&str> = ready.into_iter().collect();
        let mut order = Vec::new();

        while let Some(node_id) = queue.pop_front() {
            order.push(node_id.to_string());

            if let Some(deps) = dependents.get(node_id) {
                let mut next_ready = Vec::new();
                for &dep_id in deps {
                    if let Some(deg) = in_degree.get_mut(dep_id) {
                        *deg -= 1;
                        if *deg == 0 {
                            next_ready.push(dep_id);
                        }
                    }
                }
                // Sort for determinism
                next_ready.sort();
                queue.extend(next_ready);
            }
        }

        if order.len() != graph.nodes.len() {
            return Err(DioError::Graph(
                "Circular dependency detected during execution".into(),
            ));
        }

        Ok(order)
    }

    fn execute_node(&self, execution_id: &str, node_id: &str) -> DioResult<()> {
        // Clone node data for execution
        let node = {
            let executions = self.executions.read();
            let ctx = executions.get(execution_id).unwrap();
            ctx.graph
                .get_node(node_id)
                .ok_or_else(|| DioError::Execution(format!("Node not found: {}", node_id)))?
                .clone()
        };

        // Record node start
        {
            let mut executions = self.executions.write();
            let ctx = executions.get_mut(execution_id).unwrap();

            let mut data = HashMap::new();
            data.insert("node_id".into(), serde_json::Value::String(node_id.into()));
            data.insert(
                "node_type".into(),
                serde_json::Value::String(node.node_type.to_string()),
            );
            data.insert(
                "determinism".into(),
                serde_json::Value::String(node.determinism.to_string()),
            );
            ctx.transcript.add_entry(EntryType::NodeStart, data);
        }

        // Enforce node policies
        {
            let policy_snapshot = {
                let executions = self.executions.read();
                executions
                    .get(execution_id)
                    .expect("validated execution")
                    .policy_snapshot
                    .clone()
            };
            let mut executions = self.executions.write();
            let ctx = executions.get_mut(execution_id).unwrap();

            if let Err(e) = policy_snapshot.enforce_node(&node, &mut ctx.transcript) {
                let mut data = HashMap::new();
                data.insert("node_id".into(), serde_json::Value::String(node_id.into()));
                data.insert("error".into(), serde_json::Value::String(e.to_string()));
                ctx.transcript.add_entry(EntryType::NodeFailure, data);
                return Err(e);
            }
        }

        // Simulate execution with deterministic input hash
        let result = self.simulate_node(&node);

        // Record completion
        {
            let mut executions = self.executions.write();
            let ctx = executions.get_mut(execution_id).unwrap();

            ctx.determinism_tracker
                .record(node_id.to_string(), node.determinism);
            ctx.node_results.insert(node_id.to_string(), result.clone());

            let mut data = HashMap::new();
            data.insert("node_id".into(), serde_json::Value::String(node_id.into()));
            data.insert("result".into(), result);
            data.insert(
                "determinism".into(),
                serde_json::Value::String(node.determinism.to_string()),
            );
            ctx.transcript.add_entry(EntryType::NodeComplete, data);
        }

        Ok(())
    }

    fn simulate_node(&self, node: &GraphNode) -> serde_json::Value {
        // Compute deterministic input hash
        let mut hasher = Sha256::new();
        hasher.update(node.id.as_bytes());
        hasher.update(node.node_type.to_string().as_bytes());

        let mut keys: Vec<_> = node.data.keys().collect();
        keys.sort();
        for k in keys {
            hasher.update(k.as_bytes());
            hasher.update(node.data[k].to_string().as_bytes());
        }

        let input_hash = format!("{:x}", hasher.finalize());

        serde_json::json!({
            "node_id": node.id,
            "status": "success",
            "input_hash": input_hash,
            "simulated": true
        })
    }

    /// Verify execution integrity: transcript chain, graph hash, determinism hash.
    pub fn verify(&self, execution_id: &str) -> DioResult<bool> {
        let executions = self.executions.read();
        let ctx = executions
            .get(execution_id)
            .ok_or_else(|| DioError::State(format!("Unknown execution ID: {}", execution_id)))?;

        if ctx.status != ExecutionStatus::Completed {
            return Ok(false);
        }

        // Verify transcript integrity
        ctx.transcript.verify_integrity()?;

        if ctx.transcript.execution_id != ctx.execution_id
            || ctx.transcript.policy_hash.as_deref() != Some(ctx.policy_hash.as_str())
            || ctx.policy_snapshot.hash()? != ctx.policy_hash
        {
            return Ok(false);
        }

        // Verify graph hash
        if ctx.graph.hash() != ctx.transcript.graph_hash {
            return Ok(false);
        }

        // Verify determinism hash
        let Some(recorded) = ctx.transcript.determinism_hash.as_deref() else {
            return Ok(false);
        };
        if ctx.determinism_tracker.hash() != recorded {
            return Ok(false);
        }

        let submissions = ctx.transcript.get_entries_by_type(EntryType::Submission);
        let completions = ctx.transcript.get_entries_by_type(EntryType::Completion);
        if submissions.len() != 1
            || completions.len() != 1
            || !ctx
                .transcript
                .entries()
                .last()
                .is_some_and(|entry| entry.entry_type == EntryType::Completion)
            || !ctx
                .transcript
                .get_entries_by_type(EntryType::Failure)
                .is_empty()
            || !ctx
                .transcript
                .get_entries_by_type(EntryType::NodeFailure)
                .is_empty()
            || !ctx
                .transcript
                .get_entries_by_type(EntryType::PolicyViolation)
                .is_empty()
        {
            return Ok(false);
        }
        let submission = submissions[0];
        if submission
            .data
            .get("graph_hash")
            .and_then(|value| value.as_str())
            != Some(ctx.transcript.graph_hash.as_str())
        {
            return Ok(false);
        }

        let policy_bindings: Vec<_> = ctx
            .transcript
            .get_entries_by_type(EntryType::PolicyDecision)
            .into_iter()
            .filter(|entry| {
                entry.data.get("scope").and_then(|value| value.as_str()) == Some("execution")
                    && entry.data.get("outcome").and_then(|value| value.as_str())
                        == Some("snapshot_bound")
            })
            .collect();
        if policy_bindings.len() != 1
            || policy_bindings[0]
                .data
                .get("policy_hash")
                .and_then(|value| value.as_str())
                != Some(ctx.policy_hash.as_str())
        {
            return Ok(false);
        }

        let starts = ctx.transcript.get_entries_by_type(EntryType::NodeStart);
        let node_completions = ctx.transcript.get_entries_by_type(EntryType::NodeComplete);
        if starts.len() != ctx.graph.nodes.len()
            || node_completions.len() != ctx.graph.nodes.len()
            || ctx.node_results.len() != ctx.graph.nodes.len()
        {
            return Ok(false);
        }
        let completed_ids: HashSet<_> = node_completions
            .iter()
            .filter_map(|entry| entry.data.get("node_id").and_then(|value| value.as_str()))
            .collect();
        if completed_ids.len() != ctx.graph.nodes.len()
            || ctx
                .graph
                .nodes
                .iter()
                .any(|node| !completed_ids.contains(node.id.as_str()))
        {
            return Ok(false);
        }

        Ok(true)
    }

    /// Get execution status.
    pub fn status(&self, execution_id: &str) -> Option<ExecutionStatus> {
        self.executions.read().get(execution_id).map(|c| c.status)
    }

    /// Get a copy of the transcript.
    pub fn transcript(&self, execution_id: &str) -> Option<ExecutionTranscript> {
        self.executions
            .read()
            .get(execution_id)
            .map(|c| c.transcript.clone())
    }

    /// Add a policy rule to the engine.
    pub fn add_policy(&self, rule: PolicyRule) {
        self.policy_engine.write().add_rule(rule);
    }
}

// =============================================================================
// UNIT TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn node(id: &str, node_type: NodeType, deps: &[&str]) -> GraphNode {
        GraphNode::new(
            id.into(),
            node_type,
            HashMap::new(),
            Determinism::Deterministic,
            deps.iter().map(|s| s.to_string()).collect(),
            HashMap::new(),
        )
        .unwrap()
    }

    #[test]
    fn test_graph_empty_rejected() {
        let result = ExecutionGraph::new(vec![], HashMap::new(), "1.0".into());
        assert!(matches!(result, Err(DioError::Graph(_))));
    }

    #[test]
    fn test_graph_duplicate_ids_rejected() {
        let n1 = node("a", NodeType::Output, &[]);
        let n2 = node("a", NodeType::Output, &[]);
        let result = ExecutionGraph::new(vec![n1, n2], HashMap::new(), "1.0".into());
        assert!(matches!(result, Err(DioError::Graph(_))));
    }

    #[test]
    fn test_graph_cycle_detected() {
        let n1 = node("a", NodeType::Output, &["b"]);
        let n2 = node("b", NodeType::Output, &["a"]);
        assert!(matches!(
            ExecutionGraph::new(vec![n1, n2], HashMap::new(), "1.0".into()),
            Err(DioError::Graph(_))
        ));
    }

    #[test]
    fn test_graph_missing_dep_detected() {
        let n1 = node("a", NodeType::Output, &["missing"]);
        assert!(matches!(
            ExecutionGraph::new(vec![n1], HashMap::new(), "1.0".into()),
            Err(DioError::Graph(_))
        ));
    }

    #[test]
    fn test_graph_hash_determinism() {
        let n1 = node("a", NodeType::Output, &[]);
        let n2 = node("b", NodeType::ModelCall, &["a"]);

        let g1 = ExecutionGraph::new(vec![n1.clone(), n2.clone()], HashMap::new(), "1.0".into())
            .unwrap();
        let g2 = ExecutionGraph::new(vec![n2, n1], HashMap::new(), "1.0".into()).unwrap();

        assert_eq!(g1.hash(), g2.hash(), "Hash must be order-independent");
    }

    #[test]
    fn test_determinism_tracker_hash_determinism() {
        let mut t1 = DeterminismTracker::new();
        t1.record("b".into(), Determinism::Deterministic);
        t1.record("a".into(), Determinism::Deterministic);

        let mut t2 = DeterminismTracker::new();
        t2.record("a".into(), Determinism::Deterministic);
        t2.record("b".into(), Determinism::Deterministic);

        assert_eq!(t1.hash(), t2.hash(), "Hash must be order-independent");
    }

    #[test]
    fn test_transcript_chain_integrity() {
        let mut t = ExecutionTranscript::new("test".into(), "hash".into(), 1000);
        t.add_entry(EntryType::Submission, HashMap::new());
        t.add_entry(EntryType::Completion, HashMap::new());
        assert!(t.verify_integrity().is_ok());
    }

    #[test]
    fn test_appended_entries_keep_timestamp_ordering_when_clock_is_behind() {
        // A creation time ahead of the wall clock models a clock that stepped
        // backwards after the transcript was created.
        let mut behind_creation = ExecutionTranscript::new("t".into(), "h".into(), u64::MAX);
        behind_creation.add_entry(EntryType::Submission, HashMap::new());
        assert!(behind_creation.verify_integrity().is_ok());

        // A prior entry ahead of the wall clock models a clock that stepped
        // backwards between two appends.
        let mut behind_entry = ExecutionTranscript::new("t".into(), "h".into(), 0);
        let future = TranscriptEntry {
            entry_type: EntryType::Submission,
            timestamp: u64::MAX,
            sequence: 0,
            data: HashMap::new(),
            prev_hash: "genesis".into(),
        };
        behind_entry.chain_head = future.hash();
        behind_entry.next_sequence = 1;
        behind_entry.entries.push(future);
        assert!(behind_entry.verify_integrity().is_ok());
        behind_entry.add_entry(EntryType::Completion, HashMap::new());
        assert!(behind_entry.verify_integrity().is_ok());

        let key = b"secret_key_32_bytes_exactly!!!!";
        behind_entry.sign(key);
        assert!(behind_entry.verify_signature(key));
    }

    #[test]
    fn test_transcript_signing() {
        let mut t = ExecutionTranscript::new("test".into(), "hash".into(), 1000);
        t.add_entry(EntryType::Submission, HashMap::new());

        let key = b"secret_key_32_bytes_exactly!!!!";
        t.sign(key);
        assert!(t.verify_signature(key));
        assert!(!t.verify_signature(b"wrong_key_32_bytes_exactly!!!!!"));
    }

    #[test]
    fn test_transcript_signature_separates_variable_length_fields() {
        let key = b"secret_key_32_bytes_exactly!!!!";
        let mut signed = ExecutionTranscript::new("a".into(), "bc".into(), 1000);
        signed.sign(key);

        let mut substituted = ExecutionTranscript::new("ab".into(), "c".into(), 1000);
        substituted.signature = signed.signature;

        assert!(!substituted.verify_signature(key));
    }

    #[test]
    fn test_policy_model_access_enforcement() {
        let mut conditions = HashMap::new();
        conditions.insert(
            "allowed_models".into(),
            serde_json::json!(["gpt-4", "claude-3"]),
        );

        let rule = PolicyRule::new(
            "model_policy".into(),
            PolicyType::ModelAccess,
            conditions,
            vec!["allow".into()],
            "Test policy".into(),
        )
        .unwrap();

        let mut engine = PolicyEngine::new();
        engine.add_rule(rule);

        // Allowed model
        let mut data = HashMap::new();
        data.insert("model_name".into(), serde_json::json!("gpt-4"));
        let allowed_node = GraphNode::new(
            "n1".into(),
            NodeType::ModelCall,
            data,
            Determinism::Deterministic,
            vec![],
            HashMap::new(),
        )
        .unwrap();

        let mut transcript = ExecutionTranscript::new("t".into(), "h".into(), 0);
        assert!(engine.enforce_node(&allowed_node, &mut transcript).is_ok());

        // Disallowed model
        let mut data2 = HashMap::new();
        data2.insert("model_name".into(), serde_json::json!("llama-2"));
        let disallowed_node = GraphNode::new(
            "n2".into(),
            NodeType::ModelCall,
            data2,
            Determinism::Deterministic,
            vec![],
            HashMap::new(),
        )
        .unwrap();

        let result = engine.enforce_node(&disallowed_node, &mut transcript);
        assert!(matches!(result, Err(DioError::PolicyViolation { .. })));
    }

    #[test]
    fn test_model_policy_requires_explicit_model_name() {
        let mut conditions = HashMap::new();
        conditions.insert("allowed_models".into(), serde_json::json!(["gpt-4"]));

        let rule = PolicyRule::new(
            "model_policy".into(),
            PolicyType::ModelAccess,
            conditions,
            vec!["allow".into()],
            "Test policy".into(),
        )
        .unwrap();

        let mut engine = PolicyEngine::new();
        engine.add_rule(rule);

        let node = GraphNode::new(
            "n1".into(),
            NodeType::ModelCall,
            HashMap::new(),
            Determinism::Deterministic,
            vec![],
            HashMap::new(),
        )
        .unwrap();

        let mut transcript = ExecutionTranscript::new("t".into(), "h".into(), 0);
        assert!(matches!(
            engine.enforce_node(&node, &mut transcript),
            Err(DioError::PolicyViolation { .. })
        ));
    }

    #[test]
    fn test_tool_policy_requires_explicit_tool_name() {
        let mut conditions = HashMap::new();
        conditions.insert("allowed_tools".into(), serde_json::json!(["search"]));

        let rule = PolicyRule::new(
            "tool_policy".into(),
            PolicyType::ToolAccess,
            conditions,
            vec!["allow".into()],
            "Test policy".into(),
        )
        .unwrap();

        let mut engine = PolicyEngine::new();
        engine.add_rule(rule);

        let node = GraphNode::new(
            "n1".into(),
            NodeType::ToolCall,
            HashMap::new(),
            Determinism::Deterministic,
            vec![],
            HashMap::new(),
        )
        .unwrap();

        let mut transcript = ExecutionTranscript::new("t".into(), "h".into(), 0);
        assert!(matches!(
            engine.enforce_node(&node, &mut transcript),
            Err(DioError::PolicyViolation { .. })
        ));
    }

    #[test]
    fn test_cost_ceiling_blocks_expensive_graph() {
        let mut conditions = HashMap::new();
        conditions.insert("max_cost".into(), serde_json::json!(10.0));

        let rule = PolicyRule::new(
            "cost_policy".into(),
            PolicyType::CostCeiling,
            conditions,
            vec!["deny".into()],
            "Cost ceiling".into(),
        )
        .unwrap();

        let mut engine = PolicyEngine::new();
        engine.add_rule(rule);

        let mut metadata = HashMap::new();
        metadata.insert("estimated_cost".into(), serde_json::json!(11.0));
        let graph = ExecutionGraph::new(
            vec![node("n1", NodeType::Output, &[])],
            metadata,
            "1.0".into(),
        )
        .unwrap();
        let mut transcript = ExecutionTranscript::new("t".into(), graph.hash(), 0);

        assert!(matches!(
            engine.enforce_graph(&graph, &mut transcript),
            Err(DioError::PolicyViolation { .. })
        ));
    }

    #[test]
    fn test_resource_limit_max_nodes_is_enforced() {
        let mut conditions = HashMap::new();
        conditions.insert("max_nodes".into(), serde_json::json!(1));

        let rule = PolicyRule::new(
            "resource_policy".into(),
            PolicyType::ResourceLimits,
            conditions,
            vec!["deny".into()],
            "Resource limit".into(),
        )
        .unwrap();

        let mut engine = PolicyEngine::new();
        engine.add_rule(rule);

        let graph = ExecutionGraph::new(
            vec![
                node("n1", NodeType::Output, &[]),
                node("n2", NodeType::Output, &[]),
            ],
            HashMap::new(),
            "1.0".into(),
        )
        .unwrap();
        let mut transcript = ExecutionTranscript::new("t".into(), graph.hash(), 0);

        assert!(matches!(
            engine.enforce_graph(&graph, &mut transcript),
            Err(DioError::PolicyViolation { .. })
        ));
    }

    #[test]
    fn test_human_approval_policy_blocks_unapproved_graph() {
        let mut conditions = HashMap::new();
        conditions.insert("required".into(), serde_json::json!(true));

        let rule = PolicyRule::new(
            "approval_policy".into(),
            PolicyType::HumanApproval,
            conditions,
            vec!["deny".into()],
            "Approval gate".into(),
        )
        .unwrap();

        let mut engine = PolicyEngine::new();
        engine.add_rule(rule);

        let graph = ExecutionGraph::new(
            vec![node("n1", NodeType::Output, &[])],
            HashMap::new(),
            "1.0".into(),
        )
        .unwrap();
        let mut transcript = ExecutionTranscript::new("t".into(), graph.hash(), 0);

        assert!(matches!(
            engine.enforce_graph(&graph, &mut transcript),
            Err(DioError::PolicyViolation { .. })
        ));
    }

    #[test]
    fn test_orchestrator_full_lifecycle() {
        let mut engine = PolicyEngine::new();
        let mut conditions = HashMap::new();
        conditions.insert("allowed_models".into(), serde_json::json!(["test-model"]));
        engine.add_rule(
            PolicyRule::new(
                "model_access".into(),
                PolicyType::ModelAccess,
                conditions,
                vec!["allow".into()],
                "Authorize the test model".into(),
            )
            .unwrap(),
        );
        let orchestrator = IntelligenceOrchestrator::new(engine, 100);

        let n1 = node("input", NodeType::Output, &[]);
        let mut model_data = HashMap::new();
        model_data.insert("model_name".into(), serde_json::json!("test-model"));
        let n2 = GraphNode::new(
            "process".into(),
            NodeType::ModelCall,
            model_data,
            Determinism::Deterministic,
            vec!["input".into()],
            HashMap::new(),
        )
        .unwrap();
        let n3 = node("output", NodeType::Output, &["process"]);

        let graph = ExecutionGraph::new(vec![n1, n2, n3], HashMap::new(), "1.0".into()).unwrap();

        let exec_id = orchestrator.submit_graph(graph).unwrap();
        assert_eq!(
            orchestrator.status(&exec_id),
            Some(ExecutionStatus::Pending)
        );

        let transcript = orchestrator.execute(&exec_id).unwrap();
        assert_eq!(
            orchestrator.status(&exec_id),
            Some(ExecutionStatus::Completed)
        );

        // Verify integrity
        assert!(orchestrator.verify(&exec_id).unwrap());
        assert!(transcript.verify_integrity().is_ok());
        assert!(transcript.determinism_hash.is_some());

        // Check all nodes were executed
        let completions = transcript.get_entries_by_type(EntryType::NodeComplete);
        assert_eq!(completions.len(), 3);
    }

    #[test]
    fn test_orchestrator_policy_blocks_execution() {
        let mut engine = PolicyEngine::new();

        let mut conditions = HashMap::new();
        conditions.insert(
            "allowed_models".into(),
            serde_json::json!(["allowed-model"]),
        );
        engine.add_rule(
            PolicyRule::new(
                "strict".into(),
                PolicyType::ModelAccess,
                conditions,
                vec!["allow".into()],
                "Strict model policy".into(),
            )
            .unwrap(),
        );

        let orchestrator = IntelligenceOrchestrator::new(engine, 100);

        let mut data = HashMap::new();
        data.insert("model_name".into(), serde_json::json!("forbidden-model"));

        let n = GraphNode::new(
            "bad_node".into(),
            NodeType::ModelCall,
            data,
            Determinism::Deterministic,
            vec![],
            HashMap::new(),
        )
        .unwrap();

        let graph = ExecutionGraph::new(vec![n], HashMap::new(), "1.0".into()).unwrap();
        let exec_id = orchestrator.submit_graph(graph).unwrap();

        let result = orchestrator.execute(&exec_id);
        assert!(matches!(result, Err(DioError::PolicyViolation { .. })));
        assert_eq!(orchestrator.status(&exec_id), Some(ExecutionStatus::Failed));
        let transcript = orchestrator.transcript(&exec_id).unwrap();
        assert_eq!(transcript.get_entries_by_type(EntryType::Failure).len(), 1);
        assert!(transcript.determinism_hash.is_some());
        assert!(!orchestrator.verify(&exec_id).unwrap());
    }

    #[test]
    fn test_submit_revalidates_public_graph_state() {
        let empty = ExecutionGraph {
            nodes: vec![],
            metadata: HashMap::new(),
            version: "1.0".into(),
        };
        let orchestrator = IntelligenceOrchestrator::new(PolicyEngine::new(), 10);
        assert!(matches!(
            orchestrator.submit_graph(empty),
            Err(DioError::Graph(_))
        ));

        let unsupported = ExecutionGraph {
            nodes: vec![node("output", NodeType::Output, &[])],
            metadata: HashMap::new(),
            version: "2.0".into(),
        };
        assert!(matches!(
            orchestrator.submit_graph(unsupported),
            Err(DioError::Graph(_))
        ));
    }

    #[test]
    fn test_malformed_deserialized_policy_fails_closed() {
        let mut conditions = HashMap::new();
        conditions.insert("max_nodes".into(), serde_json::json!(-1));
        assert!(matches!(
            PolicyRule::new(
                "bad_limit".into(),
                PolicyType::ResourceLimits,
                conditions.clone(),
                vec!["deny".into()],
                "Invalid limit".into(),
            ),
            Err(DioError::Validation(_))
        ));

        let malformed = PolicyRule {
            id: "bad_limit".into(),
            policy_type: PolicyType::ResourceLimits,
            conditions,
            actions: vec!["deny".into()],
            description: "Bypassed constructor".into(),
            priority: 0,
        };
        let mut engine = PolicyEngine::new();
        engine.add_rule(malformed);
        let graph = ExecutionGraph::new(
            vec![node("output", NodeType::Output, &[])],
            HashMap::new(),
            "1.0".into(),
        )
        .unwrap();
        let mut transcript = ExecutionTranscript::new("t".into(), graph.hash(), 0);
        assert!(matches!(
            engine.enforce_graph(&graph, &mut transcript),
            Err(DioError::Validation(_))
        ));
    }

    #[test]
    fn test_policy_hash_and_enforcement_share_total_rule_order() {
        let make_rule = |id: &str| {
            let mut conditions = HashMap::new();
            conditions.insert("allowed_models".into(), serde_json::json!(["model"]));
            PolicyRule::new(
                id.into(),
                PolicyType::ModelAccess,
                conditions,
                vec!["allow".into()],
                id.into(),
            )
            .unwrap()
        };
        let a = make_rule("a");
        let z = make_rule("z");

        let mut first = PolicyEngine::new();
        first.add_rule(z.clone());
        first.add_rule(a.clone());
        let mut second = PolicyEngine::new();
        second.add_rule(a);
        second.add_rule(z);

        assert_eq!(first.hash().unwrap(), second.hash().unwrap());
        assert_eq!(
            first
                .rules()
                .iter()
                .map(|rule| rule.id.as_str())
                .collect::<Vec<_>>(),
            second
                .rules()
                .iter()
                .map(|rule| rule.id.as_str())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_privileged_nodes_require_explicit_matching_authorization() {
        let cases = [
            (NodeType::ModelCall, "model_name", "model-a"),
            (NodeType::ToolCall, "tool_name", "search"),
            (NodeType::SideEffect, "effect_type", "write_file"),
        ];
        let engine = PolicyEngine::new();

        for (node_type, key, value) in cases {
            let mut data = HashMap::new();
            data.insert(key.into(), serde_json::json!(value));
            let governed = GraphNode::new(
                format!("node_{}", node_type),
                node_type,
                data,
                Determinism::Deterministic,
                vec![],
                HashMap::new(),
            )
            .unwrap();
            let mut transcript = ExecutionTranscript::new("t".into(), "h".into(), 0);
            assert!(matches!(
                engine.enforce_node(&governed, &mut transcript),
                Err(DioError::PolicyViolation { .. })
            ));
        }
    }

    #[test]
    fn test_human_approval_is_bound_to_trusted_graph_hash() {
        let mut metadata = HashMap::new();
        metadata.insert("human_approved".into(), serde_json::json!(true));
        let graph = ExecutionGraph::new(
            vec![node("output", NodeType::Output, &[])],
            metadata,
            "1.0".into(),
        )
        .unwrap();

        let mut untrusted_conditions = HashMap::new();
        untrusted_conditions.insert("required".into(), serde_json::json!(true));
        let untrusted_rule = PolicyRule::new(
            "approval".into(),
            PolicyType::HumanApproval,
            untrusted_conditions,
            vec!["deny".into()],
            "Approval".into(),
        )
        .unwrap();
        let mut untrusted_engine = PolicyEngine::new();
        untrusted_engine.add_rule(untrusted_rule);
        let mut transcript = ExecutionTranscript::new("t".into(), graph.hash(), 0);
        assert!(matches!(
            untrusted_engine.enforce_graph(&graph, &mut transcript),
            Err(DioError::PolicyViolation { .. })
        ));

        let mut trusted_conditions = HashMap::new();
        trusted_conditions.insert("required".into(), serde_json::json!(true));
        trusted_conditions.insert(
            "approved_graph_hashes".into(),
            serde_json::json!([graph.hash()]),
        );
        let mut trusted_engine = PolicyEngine::new();
        trusted_engine.add_rule(
            PolicyRule::new(
                "approval".into(),
                PolicyType::HumanApproval,
                trusted_conditions,
                vec!["deny".into()],
                "Approval".into(),
            )
            .unwrap(),
        );
        let mut trusted_transcript = ExecutionTranscript::new("t".into(), graph.hash(), 0);
        assert!(trusted_engine
            .enforce_graph(&graph, &mut trusted_transcript)
            .is_ok());
    }

    #[test]
    fn test_cost_ceiling_uses_conservative_nonnegative_total() {
        let mut conditions = HashMap::new();
        conditions.insert("max_cost".into(), serde_json::json!(10.0));
        let mut engine = PolicyEngine::new();
        engine.add_rule(
            PolicyRule::new(
                "cost".into(),
                PolicyType::CostCeiling,
                conditions,
                vec!["deny".into()],
                "Cost ceiling".into(),
            )
            .unwrap(),
        );

        let mut data = HashMap::new();
        data.insert("cost".into(), serde_json::json!(100.0));
        let costly = GraphNode::new(
            "costly".into(),
            NodeType::Output,
            data,
            Determinism::Deterministic,
            vec![],
            HashMap::new(),
        )
        .unwrap();
        let mut metadata = HashMap::new();
        metadata.insert("estimated_cost".into(), serde_json::json!(1.0));
        let graph = ExecutionGraph::new(vec![costly], metadata, "1.0".into()).unwrap();
        let mut transcript = ExecutionTranscript::new("t".into(), graph.hash(), 0);
        assert!(matches!(
            engine.enforce_graph(&graph, &mut transcript),
            Err(DioError::PolicyViolation { .. })
        ));

        let mut negative = HashMap::new();
        negative.insert("cost".into(), serde_json::json!(-1.0));
        assert!(GraphNode::new(
            "negative".into(),
            NodeType::Output,
            negative,
            Determinism::Deterministic,
            vec![],
            HashMap::new(),
        )
        .is_err());
    }

    #[test]
    fn test_cost_decision_is_stable_for_graph_hash_equivalent_order() {
        fn cost_node(id: &str, cost: f64) -> GraphNode {
            let mut data = HashMap::new();
            data.insert("cost".into(), serde_json::json!(cost));
            GraphNode::new(
                id.into(),
                NodeType::Output,
                data,
                Determinism::Deterministic,
                vec![],
                HashMap::new(),
            )
            .unwrap()
        }

        let big = 9_007_199_254_740_992.0_f64;
        let big_node = cost_node("big", big);
        let one_a = cost_node("one_a", 1.0);
        let first = ExecutionGraph::new(
            vec![big_node.clone(), one_a.clone()],
            HashMap::new(),
            "1.0".into(),
        )
        .unwrap();
        let reordered =
            ExecutionGraph::new(vec![one_a, big_node], HashMap::new(), "1.0".into()).unwrap();
        assert_eq!(first.hash(), reordered.hash());

        let mut conditions = HashMap::new();
        conditions.insert("max_cost".into(), serde_json::json!(big));
        let mut engine = PolicyEngine::new();
        engine.add_rule(
            PolicyRule::new(
                "cost".into(),
                PolicyType::CostCeiling,
                conditions,
                vec!["deny".into()],
                "Cost ceiling".into(),
            )
            .unwrap(),
        );

        for graph in [first, reordered] {
            let mut transcript = ExecutionTranscript::new("t".into(), graph.hash(), 0);
            assert!(matches!(
                engine.enforce_graph(&graph, &mut transcript),
                Err(DioError::PolicyViolation { .. })
            ));
        }
    }

    #[test]
    fn test_resource_totals_and_egress_fields_fail_closed() {
        let mut resource_conditions = HashMap::new();
        resource_conditions.insert("max_tokens".into(), serde_json::json!(10));
        let mut resource_engine = PolicyEngine::new();
        resource_engine.add_rule(
            PolicyRule::new(
                "resources".into(),
                PolicyType::ResourceLimits,
                resource_conditions,
                vec!["deny".into()],
                "Token limit".into(),
            )
            .unwrap(),
        );
        let models: Vec<_> = ["a", "b"]
            .iter()
            .map(|id| {
                let mut data = HashMap::new();
                data.insert("model_name".into(), serde_json::json!("model"));
                data.insert("tokens".into(), serde_json::json!(6));
                GraphNode::new(
                    (*id).into(),
                    NodeType::ModelCall,
                    data,
                    Determinism::Deterministic,
                    vec![],
                    HashMap::new(),
                )
                .unwrap()
            })
            .collect();
        let graph = ExecutionGraph::new(models, HashMap::new(), "1.0".into()).unwrap();
        let mut transcript = ExecutionTranscript::new("t".into(), graph.hash(), 0);
        assert!(matches!(
            resource_engine.enforce_graph(&graph, &mut transcript),
            Err(DioError::PolicyViolation { .. })
        ));

        let mut egress_engine = PolicyEngine::new();
        let mut tool_conditions = HashMap::new();
        tool_conditions.insert("allowed_tools".into(), serde_json::json!(["search"]));
        egress_engine.add_rule(
            PolicyRule::new(
                "tools".into(),
                PolicyType::ToolAccess,
                tool_conditions,
                vec!["allow".into()],
                "Tool access".into(),
            )
            .unwrap(),
        );
        let mut egress_conditions = HashMap::new();
        egress_conditions.insert(
            "allowed_domains".into(),
            serde_json::json!(["trusted.example"]),
        );
        egress_engine.add_rule(
            PolicyRule::new(
                "egress".into(),
                PolicyType::DataEgress,
                egress_conditions,
                vec!["allow".into()],
                "Egress".into(),
            )
            .unwrap(),
        );
        let mut tool_data = HashMap::new();
        tool_data.insert("tool_name".into(), serde_json::json!("search"));
        let tool = GraphNode::new(
            "tool".into(),
            NodeType::ToolCall,
            tool_data,
            Determinism::Deterministic,
            vec![],
            HashMap::new(),
        )
        .unwrap();
        let mut egress_transcript = ExecutionTranscript::new("t".into(), "h".into(), 0);
        assert!(matches!(
            egress_engine.enforce_node(&tool, &mut egress_transcript),
            Err(DioError::PolicyViolation { .. })
        ));
    }

    #[test]
    fn test_declared_egress_and_retries_are_governed_on_every_node_type() {
        fn declaring(id: &str, key: &str, value: serde_json::Value) -> GraphNode {
            let mut data = HashMap::new();
            data.insert(key.into(), value);
            GraphNode::new(
                id.into(),
                NodeType::Output,
                data,
                Determinism::Deterministic,
                vec![],
                HashMap::new(),
            )
            .unwrap()
        }

        let mut egress_conditions = HashMap::new();
        egress_conditions.insert(
            "allowed_domains".into(),
            serde_json::json!(["trusted.example"]),
        );
        let mut egress_engine = PolicyEngine::new();
        egress_engine.add_rule(
            PolicyRule::new(
                "egress".into(),
                PolicyType::DataEgress,
                egress_conditions,
                vec!["allow".into()],
                "Egress".into(),
            )
            .unwrap(),
        );
        // An output node that declares egress to a domain outside the allow-list
        // must be denied exactly like a model, tool or side-effect node.
        let mut transcript = ExecutionTranscript::new("t".into(), "h".into(), 0);
        assert!(matches!(
            egress_engine.enforce_node(
                &declaring(
                    "leak",
                    "egress_domain",
                    serde_json::json!("untrusted.example")
                ),
                &mut transcript
            ),
            Err(DioError::PolicyViolation { .. })
        ));
        assert!(egress_engine
            .enforce_node(
                &declaring("ok", "egress_domain", serde_json::json!("trusted.example")),
                &mut transcript
            )
            .is_ok());
        assert!(egress_engine
            .enforce_node(&node("silent", NodeType::Output, &[]), &mut transcript)
            .is_ok());

        let mut retry_conditions = HashMap::new();
        retry_conditions.insert("max_retries".into(), serde_json::json!(3));
        let mut retry_engine = PolicyEngine::new();
        retry_engine.add_rule(
            PolicyRule::new(
                "retries".into(),
                PolicyType::ResourceLimits,
                retry_conditions,
                vec!["deny".into()],
                "Retry limit".into(),
            )
            .unwrap(),
        );
        // Each node is within the limit, but the declared total is not.
        let graph = ExecutionGraph::new(
            vec![
                declaring("a", "retry_count", serde_json::json!(2)),
                declaring("b", "retry_count", serde_json::json!(2)),
            ],
            HashMap::new(),
            "1.0".into(),
        )
        .unwrap();
        let mut transcript = ExecutionTranscript::new("t".into(), graph.hash(), 0);
        assert!(matches!(
            retry_engine.enforce_graph(&graph, &mut transcript),
            Err(DioError::PolicyViolation { .. })
        ));

        let within = ExecutionGraph::new(
            vec![
                declaring("a", "retry_count", serde_json::json!(2)),
                node("b", NodeType::Output, &[]),
            ],
            HashMap::new(),
            "1.0".into(),
        )
        .unwrap();
        let mut transcript = ExecutionTranscript::new("t".into(), within.hash(), 0);
        assert!(retry_engine.enforce_graph(&within, &mut transcript).is_ok());
    }

    #[test]
    fn test_signature_verification_rejects_entry_tampering() {
        let mut transcript = ExecutionTranscript::new("test".into(), "hash".into(), 1000);
        transcript.add_entry(EntryType::Submission, HashMap::new());
        let key = b"secret_key_32_bytes_exactly!!!!";
        transcript.sign(key);
        transcript.entries[0]
            .data
            .insert("tampered".into(), serde_json::json!(true));
        assert!(!transcript.verify_signature(key));
    }

    #[test]
    fn test_cache_capacity_and_completed_only_verification() {
        let orchestrator = IntelligenceOrchestrator::new(PolicyEngine::new(), 1);
        let graph = ExecutionGraph::new(
            vec![node("output", NodeType::Output, &[])],
            HashMap::new(),
            "1.0".into(),
        )
        .unwrap();

        let first = orchestrator.submit_graph(graph.clone()).unwrap();
        assert!(!orchestrator.verify(&first).unwrap());
        assert!(matches!(
            orchestrator.submit_graph(graph.clone()),
            Err(DioError::State(_))
        ));
        orchestrator.execute(&first).unwrap();
        assert!(orchestrator.verify(&first).unwrap());

        let second = orchestrator.submit_graph(graph).unwrap();
        assert!(orchestrator.status(&first).is_none());
        assert_eq!(orchestrator.status(&second), Some(ExecutionStatus::Pending));
    }

    #[test]
    fn test_execution_binds_current_policy_and_records_snapshot() {
        let mut engine = PolicyEngine::new();
        let mut initial_conditions = HashMap::new();
        initial_conditions.insert("allowed_models".into(), serde_json::json!(["model-a"]));
        engine.add_rule(
            PolicyRule::new(
                "initial".into(),
                PolicyType::ModelAccess,
                initial_conditions,
                vec!["allow".into()],
                "Initial policy".into(),
            )
            .unwrap(),
        );
        let orchestrator = IntelligenceOrchestrator::new(engine, 10);
        let mut data = HashMap::new();
        data.insert("model_name".into(), serde_json::json!("model-a"));
        let graph = ExecutionGraph::new(
            vec![GraphNode::new(
                "model".into(),
                NodeType::ModelCall,
                data,
                Determinism::Deterministic,
                vec![],
                HashMap::new(),
            )
            .unwrap()],
            HashMap::new(),
            "1.0".into(),
        )
        .unwrap();
        let execution_id = orchestrator.submit_graph(graph).unwrap();
        let submission_policy_hash = orchestrator
            .transcript(&execution_id)
            .unwrap()
            .policy_hash
            .unwrap();

        let mut later_conditions = HashMap::new();
        later_conditions.insert("allowed_models".into(), serde_json::json!(["model-b"]));
        orchestrator.add_policy(
            PolicyRule::new(
                "initial".into(),
                PolicyType::ModelAccess,
                later_conditions,
                vec!["allow".into()],
                "Replacement policy".into(),
            )
            .unwrap(),
        );

        assert!(matches!(
            orchestrator.execute(&execution_id),
            Err(DioError::PolicyViolation { .. })
        ));
        let transcript = orchestrator.transcript(&execution_id).unwrap();
        assert_ne!(
            transcript.policy_hash.as_deref(),
            Some(submission_policy_hash.as_str())
        );
        assert_eq!(
            transcript
                .get_entries_by_type(EntryType::PolicyDecision)
                .into_iter()
                .filter(|entry| {
                    entry.data.get("scope").and_then(|value| value.as_str()) == Some("execution")
                })
                .count(),
            1
        );
        assert_eq!(
            transcript
                .get_entries_by_type(EntryType::PolicyViolation)
                .len(),
            1
        );
        assert_eq!(
            orchestrator.status(&execution_id),
            Some(ExecutionStatus::Failed)
        );
        assert!(!orchestrator.verify(&execution_id).unwrap());
    }

    #[test]
    fn test_execution_time_policy_update_can_succeed_and_verify() {
        let mut engine = PolicyEngine::new();
        let mut access = HashMap::new();
        access.insert("allowed_models".into(), serde_json::json!(["model-a"]));
        engine.add_rule(
            PolicyRule::new(
                "access".into(),
                PolicyType::ModelAccess,
                access,
                vec!["allow".into()],
                "Model access".into(),
            )
            .unwrap(),
        );
        let orchestrator = IntelligenceOrchestrator::new(engine, 10);
        let mut data = HashMap::new();
        data.insert("model_name".into(), serde_json::json!("model-a"));
        let graph = ExecutionGraph::new(
            vec![GraphNode::new(
                "model".into(),
                NodeType::ModelCall,
                data,
                Determinism::Deterministic,
                vec![],
                HashMap::new(),
            )
            .unwrap()],
            HashMap::new(),
            "1.0".into(),
        )
        .unwrap();
        let execution_id = orchestrator.submit_graph(graph).unwrap();
        let submitted_hash = orchestrator
            .transcript(&execution_id)
            .unwrap()
            .policy_hash
            .unwrap();

        let mut limits = HashMap::new();
        limits.insert("max_nodes".into(), serde_json::json!(1));
        orchestrator.add_policy(
            PolicyRule::new(
                "capacity".into(),
                PolicyType::ResourceLimits,
                limits,
                vec!["deny".into()],
                "Node capacity".into(),
            )
            .unwrap(),
        );

        let transcript = orchestrator.execute(&execution_id).unwrap();
        assert_ne!(
            transcript.policy_hash.as_deref(),
            Some(submitted_hash.as_str())
        );
        assert!(orchestrator.verify(&execution_id).unwrap());
    }

    #[test]
    fn test_concurrent_execute_has_exactly_one_winner() {
        let orchestrator = Arc::new(IntelligenceOrchestrator::new(PolicyEngine::new(), 10));
        let graph = ExecutionGraph::new(
            vec![node("output", NodeType::Output, &[])],
            HashMap::new(),
            "1.0".into(),
        )
        .unwrap();
        let execution_id = orchestrator.submit_graph(graph).unwrap();
        let barrier = Arc::new(Barrier::new(3));

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let orchestrator = Arc::clone(&orchestrator);
                let execution_id = execution_id.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    orchestrator.execute(&execution_id)
                })
            })
            .collect();
        barrier.wait();
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(DioError::State(_))))
                .count(),
            1
        );
        let transcript = orchestrator.transcript(&execution_id).unwrap();
        assert_eq!(
            transcript.get_entries_by_type(EntryType::Completion).len(),
            1
        );
    }

    #[test]
    fn test_node_id_validation() {
        // Valid IDs
        assert!(GraphNode::new(
            "valid_id".into(),
            NodeType::Output,
            HashMap::new(),
            Determinism::Deterministic,
            vec![],
            HashMap::new()
        )
        .is_ok());
        assert!(GraphNode::new(
            "valid-id".into(),
            NodeType::Output,
            HashMap::new(),
            Determinism::Deterministic,
            vec![],
            HashMap::new()
        )
        .is_ok());
        assert!(GraphNode::new(
            "ValidId123".into(),
            NodeType::Output,
            HashMap::new(),
            Determinism::Deterministic,
            vec![],
            HashMap::new()
        )
        .is_ok());

        // Invalid: empty
        assert!(GraphNode::new(
            "".into(),
            NodeType::Output,
            HashMap::new(),
            Determinism::Deterministic,
            vec![],
            HashMap::new()
        )
        .is_err());

        // Invalid: special characters
        assert!(GraphNode::new(
            "invalid id".into(),
            NodeType::Output,
            HashMap::new(),
            Determinism::Deterministic,
            vec![],
            HashMap::new()
        )
        .is_err());
        assert!(GraphNode::new(
            "invalid/id".into(),
            NodeType::Output,
            HashMap::new(),
            Determinism::Deterministic,
            vec![],
            HashMap::new()
        )
        .is_err());
    }
}
