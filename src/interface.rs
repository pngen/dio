//! Decision interface for the DIO layer: the ops a gate may call over the
//! AGIOS wire protocol, and the daemon entry point that serves them. The
//! orchestrator, its policies and its execution cache live in this process.

use crate::agios_wire::{self, decode, wire_struct, ToWire, Value, WireSchema};
use crate::{ExecutionGraph, ExecutionTranscript, IntelligenceOrchestrator, PolicyEngine, PolicyRule, TranscriptEntry};

/// Layer name announced in the hello and in `describe`.
pub const LAYER: &str = env!("CARGO_PKG_NAME");

/// Executions the orchestrator keeps for `status`, `transcript` and `verify`.
/// Finished executions are evicted oldest first once the cache is full.
const MAX_CACHED_EXECUTIONS: usize = 1024;

/// Request body for the ops that name one execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExecutionRef {
    pub execution_id: String,
}
wire_struct!(ExecutionRef { execution_id: String });

/// Wire view of an execution transcript. The chain state stays private to
/// the orchestrator; `transcript_hash` commits to it.
#[derive(Debug, Clone)]
pub(crate) struct TranscriptView {
    pub execution_id: String,
    pub graph_hash: String,
    pub created_at: u64,
    pub entries: Vec<TranscriptEntry>,
    pub signature: Option<String>,
    pub determinism_hash: Option<String>,
    pub policy_hash: Option<String>,
    pub transcript_hash: String,
}
wire_struct!(TranscriptView {
    execution_id: String,
    graph_hash: String,
    created_at: u64,
    entries: Vec<TranscriptEntry>,
    signature: Option<String>,
    determinism_hash: Option<String>,
    policy_hash: Option<String>,
    transcript_hash: String,
});

impl TranscriptView {
    fn of(transcript: &ExecutionTranscript) -> Self {
        Self {
            execution_id: transcript.execution_id.clone(),
            graph_hash: transcript.graph_hash.clone(),
            created_at: transcript.created_at,
            entries: transcript.entries().to_vec(),
            signature: transcript.signature.clone(),
            determinism_hash: transcript.determinism_hash.clone(),
            policy_hash: transcript.policy_hash.clone(),
            transcript_hash: transcript.hash(),
        }
    }
}

const OPS: &[(&str, &str, &str)] = &[
    ("describe", "null", "description"),
    ("add_policy", "PolicyRule", "null"),
    ("submit_graph", "ExecutionGraph", "String"),
    ("execute", "ExecutionRef", "TranscriptView"),
    ("verify", "ExecutionRef", "bool"),
    ("status", "ExecutionRef", "Option<ExecutionStatus>"),
    ("transcript", "ExecutionRef", "Option<TranscriptView>"),
];

/// What the protocol enforces for this layer. Each decision op's verdict:
/// where it sits in the result, and the one value that approves.
/// The layer keeps state between calls, so every request must name the
/// epoch it was made for.
const RULES: agios_wire::Rules = agios_wire::Rules {
    verdicts: &[
        ("execute", "", agios_wire::ANY_REPLY),
    ],
    epoch_bound: true,
};

pub(crate) struct State {
    orchestrator: IntelligenceOrchestrator,
}

impl State {
    pub(crate) fn new() -> Self {
        Self { orchestrator: IntelligenceOrchestrator::new(PolicyEngine::new(), MAX_CACHED_EXECUTIONS) }
    }
}

pub(crate) fn handle(state: &mut State, op: &str, request: &Value) -> Result<Value, String> {
    let orchestrator = &state.orchestrator;
    match op {
        "describe" => {
            decode::<()>(op, request)?;
            let mut schemas = crate::wire_impls::wire_schemas();
            schemas.push(ExecutionRef::wire_schema());
            schemas.push(TranscriptView::wire_schema());
            schemas.extend(crate::agios_wire_json::json_schemas());
            Ok(agios_wire::describe(LAYER, OPS, schemas))
        }
        "add_policy" => {
            let rule: PolicyRule = decode(op, request)?;
            // A rule decoded from the wire skips PolicyRule::new, so validate it
            // here: an invalid rule would otherwise block every later execution.
            rule.validate().map_err(|e| e.to_string())?;
            orchestrator.add_policy(rule);
            Ok(Value::Null)
        }
        "submit_graph" => {
            let graph: ExecutionGraph = decode(op, request)?;
            orchestrator.submit_graph(graph).map(|id| id.to_wire()).map_err(|e| e.to_string())
        }
        "execute" => {
            let r: ExecutionRef = decode(op, request)?;
            orchestrator
                .execute(&r.execution_id)
                .map(|t| TranscriptView::of(&t).to_wire())
                .map_err(|e| e.to_string())
        }
        "verify" => {
            let r: ExecutionRef = decode(op, request)?;
            orchestrator.verify(&r.execution_id).map(|ok| ok.to_wire()).map_err(|e| e.to_string())
        }
        "status" => {
            let r: ExecutionRef = decode(op, request)?;
            Ok(orchestrator.status(&r.execution_id).to_wire())
        }
        "transcript" => {
            let r: ExecutionRef = decode(op, request)?;
            Ok(orchestrator.transcript(&r.execution_id).map(|t| TranscriptView::of(&t)).to_wire())
        }
        _ => Err(format!("unknown op `{}`", op)),
    }
}

/// Runs the layer process. With AGIOS_GATE_TOKEN set it serves decisions on
/// a loopback endpoint announced to aigosd; without it no interface starts.
pub fn run() -> ! {
    println!("{} layer running...", LAYER);
    match agios_wire::token_from_env() {
        Some(token) => {
            let mut state = State::new();
            if let Err(error) = agios_wire::serve_rules(LAYER, token, RULES, move |op, request| handle(&mut state, op, request)) {
                // serve() retries its listener; it never ends while the layer can serve.
                eprintln!("{} decision interface stopped: {}", LAYER, error);
            }
        }
        None => eprintln!(
            "{} decision interface disabled: {} must hold at least {} bytes",
            LAYER,
            agios_wire::TOKEN_ENV,
            agios_wire::MIN_TOKEN_BYTES
        ),
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod interface_tests {
    use super::*;
    use crate::agios_wire::{call, obj, parse, serve_on};
    use std::net::TcpListener;

    const TOKEN: &[u8] = b"pilot-token-0123456789abcdefghijkl";

    fn graph(model: &str) -> Value {
        parse(&format!(
            r#"{{"nodes":[{{"id":"n1","node_type":"ModelCall","data":[["model_name","{}"]],
                "determinism":"Deterministic","dependencies":[],"metadata":[]}}],
                "metadata":[],"version":"1.0"}}"#,
            model
        ))
        .expect("graph json")
    }

    fn allow_only(model: &str) -> Value {
        parse(&format!(
            r#"{{"id":"models","policy_type":"ModelAccess","conditions":[["allowed_models",["{}"]]],
                "actions":["allow"],"description":"approved models only","priority":10}}"#,
            model
        ))
        .expect("rule json")
    }

    fn id_of(v: &Value) -> String {
        v.as_str().expect("execution id").to_string()
    }

    #[test]
    fn submit_execute_verify_follow_the_orchestrator() {
        let mut state = State::new();
        assert_eq!(handle(&mut state, "add_policy", &allow_only("gpt-approved")), Ok(Value::Null));

        let id = id_of(&handle(&mut state, "submit_graph", &graph("gpt-approved")).expect("submit"));
        let r = obj(vec![("execution_id", Value::Str(id.clone()))]);
        assert_eq!(handle(&mut state, "status", &r), Ok(Value::Str("Pending".to_string())));
        let transcript = handle(&mut state, "execute", &r).expect("execute");
        assert_eq!(transcript.get("execution_id"), Some(&Value::Str(id.clone())));
        assert_eq!(handle(&mut state, "verify", &r), Ok(Value::Bool(true)));
        assert_eq!(handle(&mut state, "status", &r), Ok(Value::Str("Completed".to_string())));
        let stored = state.orchestrator.transcript(&id).expect("stored transcript");
        assert_eq!(handle(&mut state, "transcript", &r), Ok(TranscriptView::of(&stored).to_wire()));
        assert_eq!(transcript.get("transcript_hash"), Some(&Value::Str(stored.hash())));

        // A model outside the policy is denied as a policy violation.
        let denied = id_of(&handle(&mut state, "submit_graph", &graph("unvetted")).expect("submit"));
        let denied = obj(vec![("execution_id", Value::Str(denied))]);
        let err = handle(&mut state, "execute", &denied).unwrap_err();
        assert!(err.contains("Policy violation") && err.contains("not allowed"), "{}", err);
        assert_eq!(handle(&mut state, "status", &denied), Ok(Value::Str("Failed".to_string())));

        let unknown = obj(vec![("execution_id", Value::Str("missing".to_string()))]);
        assert_eq!(handle(&mut state, "status", &unknown), Ok(Value::Null));
        assert!(handle(&mut state, "execute", &unknown).is_err());
    }

    #[test]
    fn invalid_rules_and_malformed_requests_are_refused() {
        let mut state = State::new();
        let blank_id = parse(
            r#"{"id":"","policy_type":"ModelAccess","conditions":[],"actions":[],"description":"x","priority":0}"#,
        )
        .unwrap();
        assert!(handle(&mut state, "add_policy", &blank_id).is_err());
        let wrong_action = agios_wire::to_json(&allow_only("m")).replace("\"allow\"", "\"deny\"");
        assert!(handle(&mut state, "add_policy", &parse(&wrong_action).unwrap()).is_err());
        // Refused rules must not block later executions. Model calls are
        // default-deny, so one valid rule authorizes the model.
        let id = id_of(&handle(&mut state, "submit_graph", &graph("m")).expect("submit"));
        let r = obj(vec![("execution_id", Value::Str(id))]);
        assert!(handle(&mut state, "execute", &r).unwrap_err().contains("no explicit model authorization"));
        assert_eq!(handle(&mut state, "add_policy", &allow_only("m")), Ok(Value::Null));
        let id = id_of(&handle(&mut state, "submit_graph", &graph("m")).expect("submit"));
        assert!(handle(&mut state, "execute", &obj(vec![("execution_id", Value::Str(id))])).is_ok());

        assert!(handle(&mut state, "drop_policies", &Value::Null).unwrap_err().contains("unknown op"));
        let extra = parse(r#"{"execution_id":"x","force":true}"#).unwrap();
        assert!(handle(&mut state, "verify", &extra).unwrap_err().contains("unknown field `force`"));
        assert!(handle(&mut state, "submit_graph", &Value::Null).is_err());
    }

    #[test]
    fn describe_lists_ops_and_wire_types() {
        let out = handle(&mut State::new(), "describe", &Value::Null).expect("describe");
        assert_eq!(out.get("layer"), Some(&Value::Str("dio".to_string())));
        let text = agios_wire::to_json(&out);
        assert!(text.contains("struct crate::ExecutionGraph") && text.contains("TranscriptView"));
    }

    #[test]
    fn network_round_trip_through_the_decision_interface() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let mut state = State::new();
        std::thread::spawn(move || {
            serve_on(listener, LAYER, TOKEN.to_vec(), "test".to_string(), move |op, r| handle(&mut state, op, r))
        });
        assert_eq!(call(&addr, LAYER, TOKEN, "add_policy", &allow_only("m")).expect("policy").result, Value::Null);
        let submitted = call(&addr, LAYER, TOKEN, "submit_graph", &graph("m")).expect("submit");
        let r = obj(vec![("execution_id", submitted.result.clone())]);
        let executed = call(&addr, LAYER, TOKEN, "execute", &r).expect("execute");
        assert_eq!(executed.result.get("execution_id"), Some(&submitted.result));
        assert_eq!(call(&addr, LAYER, TOKEN, "verify", &r).expect("verify").result, Value::Bool(true));
        let forged = call(&addr, LAYER, b"wrong-token-wrong-token-wrong-token!", "verify", &r);
        assert!(forged.unwrap_err().contains("unauthenticated"));
    }
}

#[cfg(test)]
mod rules_tests {
    use super::{LAYER, OPS, RULES};
    use crate::agios_wire::{call, call_in, describe, serve_on_rules, Value};
    use std::net::TcpListener;

    const TOKEN: &[u8] = b"pilot-token-0123456789abcdefghijkl";

    #[test]
    fn the_protocol_applies_this_layers_rules() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        std::thread::spawn(move || {
            serve_on_rules(listener, LAYER, TOKEN.to_vec(), "epoch-a".to_string(), RULES, |op, _| match op {
                "describe" => Ok(describe(LAYER, OPS, Vec::new())),
                _ => Err(format!("unknown op `{}`", op)),
            })
        });
        let described = call(&addr, LAYER, TOKEN, "describe", &Value::Null).expect("describe").result;
        // Every decision op is one of the layer's ops, and describe lists it.
        for (op, _, _) in RULES.verdicts {
            assert!(OPS.iter().any(|(name, _, _)| name == op), "{} is not an op", op);
            assert!(described.get("verdicts").and_then(|v| v.get(op)).is_some(), "describe omits {}", op);
        }
        // The layer keeps state between calls: a request must name the epoch
        // it was made for, and one made for an earlier instance is refused.
        assert_eq!(described.get("epoch_bound"), Some(&Value::Bool(true)));
        let unnamed = call(&addr, LAYER, TOKEN, "no_such_op", &Value::Null).unwrap_err();
        assert!(unnamed.starts_with("epoch required"), "{}", unnamed);
        let stale = call_in(&addr, LAYER, TOKEN, "no_such_op", &Value::Null, "epoch-0").unwrap_err();
        assert!(stale.starts_with("layer restarted"), "{}", stale);
        let named = call_in(&addr, LAYER, TOKEN, "no_such_op", &Value::Null, "epoch-a").unwrap_err();
        assert!(named.contains("unknown op"), "{}", named);
    }
}
