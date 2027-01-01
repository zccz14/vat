//! Self-maintaining proxy topology mesh & automatic shortest-path multi-hop router.
//!
//! Instead of forcing operators to hand-wire static relay chains, `ProxyMesh`
//! treats Host + all configured egress proxies as a directed graph:
//! - Periodically (and upon proxy mutations) probes directed edge RTTs
//!   (`Host -> P_i` and `P_i -> P_j`) with bounded concurrency (`<= 4`).
//! - Persists edge quality metrics (`EWMA RTT`, failure counts, timestamps) in
//!   SQLite (`proxy_topology_edges`) so routing survives restarts cleanly.
//! - Runs Dijkstra + K-shortest candidate path discovery to compute optimal
//!   1..=4 hop routes terminating at the requested exit proxy (`target_id`).
//! - Applies immediate cooldown circuit-breaking and automatic failover when a
//!   runtime hop fails, while remaining strictly fail-closed (the final hop is
//!   always `target_id` and traffic never falls back to direct host egress).

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as TokioMutex, Notify, Semaphore};
use tokio::task::JoinHandle;

use crate::clock::now_unix_ms;
use crate::config_db::ConfigDb;
use crate::egress::{ProxyRouteResolver, ResolvedProxyRoute, UpstreamProxyConfig};
use crate::proxy_dial::{HOST_NODE_ID, probe_edge_rtt};

pub const MAX_MESH_HOPS: usize = 4;
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const EDGE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROBE_CONCURRENCY: usize = 4;
const HOP_PENALTY_MS: f64 = 35.0;
const FAILURE_PENALTY_MS: f64 = 250.0;
const EWMA_ALPHA: f64 = 0.35;
const BASE_COOLDOWN_MS: i64 = 15_000;
const MAX_COOLDOWN_MS: i64 = 120_000;
const MAX_CANDIDATE_ROUTES: usize = 3;

#[derive(Debug, Clone)]
pub struct MeshNode {
    pub id: String,
    pub label: String,
    pub config: UpstreamProxyConfig,
    pub relay_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgeQuality {
    pub from_id: String,
    pub to_id: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ewma_rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rtt_ms: Option<u64>,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub total_successes: u64,
    #[serde(default)]
    pub total_failures: u64,
    #[serde(default)]
    pub last_checked_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub cooldown_until_ms: i64,
}

impl EdgeQuality {
    pub fn new(from_id: impl Into<String>, to_id: impl Into<String>) -> Self {
        Self {
            from_id: from_id.into(),
            to_id: to_id.into(),
            reachable: false,
            ewma_rtt_ms: None,
            last_rtt_ms: None,
            consecutive_failures: 0,
            total_successes: 0,
            total_failures: 0,
            last_checked_ms: 0,
            last_error: None,
            cooldown_until_ms: 0,
        }
    }

    pub fn record_success(&mut self, rtt_ms: u64, now_ms: i64) {
        let sample = (rtt_ms.max(1)) as f64;
        self.reachable = true;
        self.last_rtt_ms = Some(rtt_ms.max(1));
        self.ewma_rtt_ms = Some(match self.ewma_rtt_ms {
            Some(prev) => EWMA_ALPHA * sample + (1.0 - EWMA_ALPHA) * prev,
            None => sample,
        });
        self.consecutive_failures = 0;
        self.total_successes = self.total_successes.saturating_add(1);
        self.last_checked_ms = now_ms;
        self.last_error = None;
        self.cooldown_until_ms = 0;
    }

    pub fn record_failure(&mut self, error: impl Into<String>, now_ms: i64) {
        self.reachable = false;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.total_failures = self.total_failures.saturating_add(1);
        self.last_checked_ms = now_ms;
        self.last_error = Some(error.into());
        let shift = (self.consecutive_failures.saturating_sub(1)).min(4);
        let cooldown = (BASE_COOLDOWN_MS.saturating_mul(1_i64 << shift)).min(MAX_COOLDOWN_MS);
        self.cooldown_until_ms = now_ms.saturating_add(cooldown);
    }

    pub fn is_in_cooldown(&self, now_ms: i64) -> bool {
        self.cooldown_until_ms > now_ms
    }

    pub fn routing_cost(&self, now_ms: i64) -> Option<f64> {
        if !self.reachable || self.is_in_cooldown(now_ms) {
            return None;
        }
        let base_rtt = self
            .ewma_rtt_ms
            .or_else(|| self.last_rtt_ms.map(|v| v as f64))
            .unwrap_or(200.0);
        let penalty = (self.consecutive_failures as f64) * FAILURE_PENALTY_MS;
        Some(base_rtt.max(1.0) + HOP_PENALTY_MS + penalty)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteHopView {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_rtt_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRouteView {
    pub target_id: String,
    pub hops: Vec<RouteHopView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_rtt_ms: Option<u64>,
    pub direct: bool,
    pub reachable: bool,
    pub alternate_routes_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyNodeView {
    pub id: String,
    pub label: String,
    pub proxy_hint: String,
    pub relay_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopologyEdgeView {
    pub from_id: String,
    pub from_label: String,
    pub to_id: String,
    pub to_label: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ewma_rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rtt_ms: Option<u64>,
    pub consecutive_failures: u32,
    pub total_successes: u64,
    pub total_failures: u64,
    pub last_checked_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub in_cooldown: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyTopologySnapshot {
    pub nodes: Vec<TopologyNodeView>,
    pub edges: Vec<TopologyEdgeView>,
    pub routes: Vec<ResolvedRouteView>,
    pub last_sweep_ms: i64,
    pub sweep_in_progress: bool,
}

#[derive(Default)]
struct MeshState {
    nodes: HashMap<String, MeshNode>,
    node_order: Vec<String>,
    edges: HashMap<(String, String), EdgeQuality>,
}

pub struct ProxyMesh {
    db: Option<Arc<ConfigDb>>,
    state: StdRwLock<MeshState>,
    sweep_lock: TokioMutex<()>,
    sweep_in_progress: AtomicBool,
    last_sweep_ms: AtomicI64,
    wake_notify: Arc<Notify>,
}

impl std::fmt::Debug for ProxyMesh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyMesh")
            .field(
                "last_sweep_ms",
                &self.last_sweep_ms.load(AtomicOrdering::Relaxed),
            )
            .field(
                "sweep_in_progress",
                &self.sweep_in_progress.load(AtomicOrdering::Relaxed),
            )
            .finish()
    }
}

impl ProxyMesh {
    pub fn new(db: Arc<ConfigDb>) -> Self {
        let mesh = Self {
            db: Some(db),
            state: StdRwLock::new(MeshState::default()),
            sweep_lock: TokioMutex::new(()),
            sweep_in_progress: AtomicBool::new(false),
            last_sweep_ms: AtomicI64::new(0),
            wake_notify: Arc::new(Notify::new()),
        };
        mesh.load_from_db();
        mesh
    }

    pub fn in_memory(nodes: Vec<MeshNode>) -> Self {
        let mut state = MeshState::default();
        for node in nodes {
            state.node_order.push(node.id.clone());
            state.nodes.insert(node.id.clone(), node);
        }
        Self {
            db: None,
            state: StdRwLock::new(state),
            sweep_lock: TokioMutex::new(()),
            sweep_in_progress: AtomicBool::new(false),
            last_sweep_ms: AtomicI64::new(0),
            wake_notify: Arc::new(Notify::new()),
        }
    }

    fn load_from_db(&self) {
        let Some(db) = &self.db else {
            return;
        };
        let records = db.list_egress_proxy_records().unwrap_or_default();
        let saved_edges = db.list_topology_edges().unwrap_or_default();

        let mut guard = self.state.write().expect("proxy_mesh lock poisoned");
        guard.nodes.clear();
        guard.node_order.clear();
        let mut valid_ids = HashSet::new();
        for rec in records {
            if let Ok(cfg) = rec.to_upstream_config() {
                valid_ids.insert(rec.id.clone());
                guard.node_order.push(rec.id.clone());
                guard.nodes.insert(
                    rec.id.clone(),
                    MeshNode {
                        id: rec.id,
                        label: rec.label,
                        config: cfg,
                        relay_enabled: rec.relay_enabled,
                    },
                );
            }
        }
        guard.edges.clear();
        let mut latest_checked = 0_i64;
        for edge in saved_edges {
            let from_ok = edge.from_id == HOST_NODE_ID || valid_ids.contains(&edge.from_id);
            let to_ok = valid_ids.contains(&edge.to_id);
            if from_ok && to_ok {
                latest_checked = latest_checked.max(edge.last_checked_ms);
                guard
                    .edges
                    .insert((edge.from_id.clone(), edge.to_id.clone()), edge);
            }
        }
        if latest_checked > 0 {
            self.last_sweep_ms
                .store(latest_checked, AtomicOrdering::Relaxed);
        }
    }

    /// Synchronizes node definitions from SQLite after create/update/delete,
    /// pruning stale edges for deleted proxies or changed endpoints, then wakes
    /// the background topology sweeper.
    pub fn sync_nodes_from_db(&self) {
        let Some(db) = &self.db else {
            return;
        };
        let records = db.list_egress_proxy_records().unwrap_or_default();
        let mut new_nodes = HashMap::new();
        let mut new_order = Vec::new();
        let mut valid_ids = Vec::new();
        for rec in records {
            if let Ok(cfg) = rec.to_upstream_config() {
                valid_ids.push(rec.id.clone());
                new_order.push(rec.id.clone());
                new_nodes.insert(
                    rec.id.clone(),
                    MeshNode {
                        id: rec.id,
                        label: rec.label,
                        config: cfg,
                        relay_enabled: rec.relay_enabled,
                    },
                );
            }
        }

        {
            let mut guard = self.state.write().expect("proxy_mesh lock poisoned");
            // Drop cached edges touching any node whose endpoint config changed
            // or which no longer exists.
            let changed_ids: HashSet<String> = new_nodes
                .iter()
                .filter_map(|(id, next)| match guard.nodes.get(id) {
                    Some(prev) if prev.config == next.config => None,
                    _ => Some(id.clone()),
                })
                .collect();

            guard.edges.retain(|(from_id, to_id), _| {
                let from_valid = from_id == HOST_NODE_ID || new_nodes.contains_key(from_id);
                let to_valid = new_nodes.contains_key(to_id);
                from_valid
                    && to_valid
                    && !changed_ids.contains(from_id)
                    && !changed_ids.contains(to_id)
            });
            guard.nodes = new_nodes;
            guard.node_order = new_order;
        }

        let _ = db.prune_topology_edges(&valid_ids);
        self.wake_notify.notify_one();
    }

    pub fn notify_topology_change(&self) {
        self.wake_notify.notify_one();
    }

    pub fn spawn_background_loop(self: Arc<Self>) -> JoinHandle<()> {
        tokio::spawn(async move {
            // Initial sweep shortly after startup if at least one proxy exists.
            if self.has_nodes() {
                let _ = self.refresh_topology().await;
            }
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(DEFAULT_SWEEP_INTERVAL) => {}
                    _ = self.wake_notify.notified() => {
                        // Coalesce burst mutations cleanly.
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
                if self.has_nodes() {
                    let _ = self.refresh_topology().await;
                }
            }
        })
    }

    fn has_nodes(&self) -> bool {
        !self
            .state
            .read()
            .expect("proxy_mesh lock poisoned")
            .nodes
            .is_empty()
    }

    pub fn active_route_view(&self, target_id: &str) -> Option<ResolvedRouteView> {
        let now_ms = now_unix_ms();
        let guard = self.state.read().expect("proxy_mesh lock poisoned");
        build_route_view(&guard.nodes, &guard.edges, target_id, now_ms)
    }

    pub fn topology_snapshot(&self) -> ProxyTopologySnapshot {
        let now_ms = now_unix_ms();
        let guard = self.state.read().expect("proxy_mesh lock poisoned");
        let nodes: Vec<TopologyNodeView> = guard
            .node_order
            .iter()
            .filter_map(|id| guard.nodes.get(id))
            .map(|n| TopologyNodeView {
                id: n.id.clone(),
                label: n.label.clone(),
                proxy_hint: n.config.redacted_url(),
                relay_enabled: n.relay_enabled,
            })
            .collect();

        let label_of = |id: &str| -> String {
            if id == HOST_NODE_ID {
                "Host".to_string()
            } else {
                guard
                    .nodes
                    .get(id)
                    .map(|n| n.label.clone())
                    .unwrap_or_else(|| id.to_string())
            }
        };

        let mut edges: Vec<TopologyEdgeView> = guard
            .edges
            .values()
            .map(|e| TopologyEdgeView {
                from_id: e.from_id.clone(),
                from_label: label_of(&e.from_id),
                to_id: e.to_id.clone(),
                to_label: label_of(&e.to_id),
                reachable: e.reachable,
                ewma_rtt_ms: e.ewma_rtt_ms.map(|v| v.round().max(1.0) as u64),
                last_rtt_ms: e.last_rtt_ms,
                consecutive_failures: e.consecutive_failures,
                total_successes: e.total_successes,
                total_failures: e.total_failures,
                last_checked_ms: e.last_checked_ms,
                last_error: e.last_error.clone(),
                in_cooldown: e.is_in_cooldown(now_ms),
            })
            .collect();
        edges.sort_by(|a, b| {
            let a_host = a.from_id == HOST_NODE_ID;
            let b_host = b.from_id == HOST_NODE_ID;
            b_host
                .cmp(&a_host)
                .then_with(|| a.from_label.cmp(&b.from_label))
                .then_with(|| a.to_label.cmp(&b.to_label))
        });

        let routes: Vec<ResolvedRouteView> = guard
            .node_order
            .iter()
            .filter_map(|id| build_route_view(&guard.nodes, &guard.edges, id, now_ms))
            .collect();

        ProxyTopologySnapshot {
            nodes,
            edges,
            routes,
            last_sweep_ms: self.last_sweep_ms.load(AtomicOrdering::Relaxed),
            sweep_in_progress: self.sweep_in_progress.load(AtomicOrdering::Relaxed),
        }
    }

    /// Builds candidate routes for probing an unsaved/ad-hoc exit proxy URL:
    /// tries direct first, then up to 3 healthiest relay paths through the mesh
    /// so users can preflight a residential exit proxy even when Host cannot
    /// reach it directly.
    pub fn candidate_routes_for_ad_hoc_exit(
        &self,
        exit_cfg: &UpstreamProxyConfig,
    ) -> Vec<ResolvedProxyRoute> {
        let now_ms = now_unix_ms();
        let exit_label = exit_cfg.redacted_url();
        let mut out = vec![ResolvedProxyRoute {
            hop_ids: Vec::new(),
            hop_labels: vec![exit_label.clone()],
            hops: vec![exit_cfg.clone()],
            estimated_rtt_ms: None,
        }];

        let guard = self.state.read().expect("proxy_mesh lock poisoned");
        let mut relay_candidates: Vec<(f64, ResolvedProxyRoute)> = Vec::new();
        for node in guard.nodes.values() {
            if !node.relay_enabled {
                continue;
            }
            if node.config.host == exit_cfg.host && node.config.port == exit_cfg.port {
                continue;
            }
            let routes = compute_healthy_routes(&guard.nodes, &guard.edges, &node.id, now_ms, 1);
            if let Some((cost, mut prefix)) = routes.into_iter().next()
                && prefix.hops.len() < MAX_MESH_HOPS
            {
                prefix.hop_ids.clear();
                prefix.hop_labels.push(exit_label.clone());
                prefix.hops.push(exit_cfg.clone());
                relay_candidates.push((cost, prefix));
            }
        }
        relay_candidates.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal));
        for (_, route) in relay_candidates.into_iter().take(MAX_CANDIDATE_ROUTES) {
            out.push(route);
        }
        out
    }

    /// Runs a multi-wave topology probe across Host and all proxies with
    /// bounded concurrency (`<= 4`).
    ///
    /// - Wave 1: probes `Host -> P_i` for every proxy `P_i`.
    /// - Wave 2..=3: for each reachable `relay_enabled` proxy `P_i`, probes
    ///   `P_i -> P_j` (`j != i`, `P_j` not in `P_i`'s prefix) using `P_i`'s
    ///   current shortest prefix path, discovering 2-hop, 3-hop, and 4-hop
    ///   paths cleanly without needing any central server.
    pub async fn refresh_topology(&self) -> ProxyTopologySnapshot {
        let _guard = self.sweep_lock.lock().await;
        self.sweep_in_progress.store(true, AtomicOrdering::Release);

        let nodes_snapshot: Vec<MeshNode> = {
            let guard = self.state.read().expect("proxy_mesh lock poisoned");
            guard
                .node_order
                .iter()
                .filter_map(|id| guard.nodes.get(id).cloned())
                .collect()
        };

        if nodes_snapshot.is_empty() {
            let now = now_unix_ms();
            self.last_sweep_ms.store(now, AtomicOrdering::Relaxed);
            self.sweep_in_progress.store(false, AtomicOrdering::Release);
            return self.topology_snapshot();
        }

        let sem = Arc::new(Semaphore::new(MAX_PROBE_CONCURRENCY));

        // Wave 1: Host -> P_i
        let mut wave1_tasks = Vec::with_capacity(nodes_snapshot.len());
        for node in &nodes_snapshot {
            let permit_sem = Arc::clone(&sem);
            let target_id = node.id.clone();
            let target_cfg = node.config.clone();
            wave1_tasks.push(tokio::spawn(async move {
                let _permit = permit_sem.acquire_owned().await.ok();
                let res = probe_edge_rtt(&[], &target_cfg, EDGE_PROBE_TIMEOUT).await;
                (HOST_NODE_ID.to_string(), target_id, res)
            }));
        }
        for task in wave1_tasks {
            if let Ok((from_id, to_id, res)) = task.await {
                self.apply_probe_result(&from_id, &to_id, res);
            }
        }

        // Wave 2..=3: Relay edges P_i -> P_j (up to 2 relaxation passes so 3/4-hop
        // chains are discovered automatically when a relay is only reachable via
        // another relay).
        let mut probed_pairs: HashSet<(String, String)> = HashSet::new();
        for _wave in 0..2 {
            let now_ms = now_unix_ms();
            let probe_plan: Vec<(
                String,
                Vec<UpstreamProxyConfig>,
                String,
                UpstreamProxyConfig,
            )> = {
                let guard = self.state.read().expect("proxy_mesh lock poisoned");
                let mut plan = Vec::new();
                for from_node in &nodes_snapshot {
                    if !from_node.relay_enabled {
                        continue;
                    }
                    let routes = compute_healthy_routes(
                        &guard.nodes,
                        &guard.edges,
                        &from_node.id,
                        now_ms,
                        1,
                    );
                    let Some((_, prefix)) = routes.into_iter().next() else {
                        continue;
                    };
                    if prefix.hops.len() >= MAX_MESH_HOPS {
                        continue;
                    }
                    let prefix_set: HashSet<&str> =
                        prefix.hop_ids.iter().map(String::as_str).collect();
                    for to_node in &nodes_snapshot {
                        if to_node.id == from_node.id
                            || prefix_set.contains(to_node.id.as_str())
                            || probed_pairs.contains(&(from_node.id.clone(), to_node.id.clone()))
                        {
                            continue;
                        }
                        plan.push((
                            from_node.id.clone(),
                            prefix.hops.clone(),
                            to_node.id.clone(),
                            to_node.config.clone(),
                        ));
                    }
                }
                plan
            };

            if probe_plan.is_empty() {
                break;
            }

            let mut tasks = Vec::with_capacity(probe_plan.len());
            for (from_id, prefix_hops, to_id, to_cfg) in probe_plan {
                probed_pairs.insert((from_id.clone(), to_id.clone()));
                let permit_sem = Arc::clone(&sem);
                tasks.push(tokio::spawn(async move {
                    let _permit = permit_sem.acquire_owned().await.ok();
                    let res = probe_edge_rtt(&prefix_hops, &to_cfg, EDGE_PROBE_TIMEOUT).await;
                    (from_id, to_id, res)
                }));
            }

            let mut newly_succeeded = 0usize;
            for task in tasks {
                if let Ok((from_id, to_id, res)) = task.await {
                    if res.is_ok() {
                        newly_succeeded += 1;
                    }
                    self.apply_probe_result(&from_id, &to_id, res);
                }
            }
            if newly_succeeded == 0 {
                break;
            }
        }

        let now = now_unix_ms();
        self.last_sweep_ms.store(now, AtomicOrdering::Relaxed);
        self.sweep_in_progress.store(false, AtomicOrdering::Release);
        self.topology_snapshot()
    }

    fn apply_probe_result(&self, from_id: &str, to_id: &str, result: Result<u64, String>) {
        let now_ms = now_unix_ms();
        let updated = {
            let mut guard = self.state.write().expect("proxy_mesh lock poisoned");
            // Only record if the endpoints still exist in the mesh.
            let from_exists = from_id == HOST_NODE_ID || guard.nodes.contains_key(from_id);
            if !from_exists || !guard.nodes.contains_key(to_id) {
                return;
            }
            let entry = guard
                .edges
                .entry((from_id.to_string(), to_id.to_string()))
                .or_insert_with(|| EdgeQuality::new(from_id, to_id));
            match result {
                Ok(rtt_ms) => entry.record_success(rtt_ms, now_ms),
                Err(err) => entry.record_failure(err, now_ms),
            }
            entry.clone()
        };
        if let Some(db) = &self.db {
            let _ = db.upsert_topology_edge(&updated);
        }
    }

    /// Manually seeds or updates an edge in tests.
    #[cfg(test)]
    pub fn seed_edge(&self, edge: EdgeQuality) {
        let mut guard = self.state.write().expect("proxy_mesh lock poisoned");
        guard
            .edges
            .insert((edge.from_id.clone(), edge.to_id.clone()), edge);
    }
}

impl ProxyRouteResolver for ProxyMesh {
    fn candidate_routes(&self, exit_proxy_id: &str) -> Vec<ResolvedProxyRoute> {
        let now_ms = now_unix_ms();
        let guard = self.state.read().expect("proxy_mesh lock poisoned");
        compute_candidate_routes(
            &guard.nodes,
            &guard.edges,
            exit_proxy_id,
            now_ms,
            MAX_CANDIDATE_ROUTES,
        )
    }

    fn record_route_success(&self, hop_ids: &[String], total_rtt_ms: u64) {
        if hop_ids.is_empty() {
            return;
        }
        let now_ms = now_unix_ms();
        let per_hop_est = (total_rtt_ms / (hop_ids.len() as u64)).max(1);
        let mut dirty = Vec::with_capacity(hop_ids.len());
        {
            let mut guard = self.state.write().expect("proxy_mesh lock poisoned");
            for idx in 0..hop_ids.len() {
                let from_id = if idx == 0 {
                    HOST_NODE_ID
                } else {
                    hop_ids[idx - 1].as_str()
                };
                let to_id = hop_ids[idx].as_str();
                if !guard.nodes.contains_key(to_id) {
                    continue;
                }
                let entry = guard
                    .edges
                    .entry((from_id.to_string(), to_id.to_string()))
                    .or_insert_with(|| EdgeQuality::new(from_id, to_id));
                entry.reachable = true;
                entry.consecutive_failures = 0;
                entry.cooldown_until_ms = 0;
                entry.last_error = None;
                entry.total_successes = entry.total_successes.saturating_add(1);
                entry.last_checked_ms = now_ms;
                if entry.ewma_rtt_ms.is_none() {
                    entry.ewma_rtt_ms = Some(per_hop_est as f64);
                    entry.last_rtt_ms = Some(per_hop_est);
                }
                dirty.push(entry.clone());
            }
        }
        if let Some(db) = &self.db {
            for edge in &dirty {
                let _ = db.upsert_topology_edge(edge);
            }
        }
    }

    fn record_edge_failure(&self, from_id: &str, to_id: &str, error: &str) {
        self.apply_probe_result(from_id, to_id, Err(error.to_string()));
    }
}

#[derive(Clone)]
struct SearchState {
    cost: f64,
    path: Vec<String>,
}

impl PartialEq for SearchState {
    fn eq(&self, other: &Self) -> bool {
        self.cost.to_bits() == other.cost.to_bits() && self.path == other.path
    }
}

impl Eq for SearchState {}

impl PartialOrd for SearchState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SearchState {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse ordering for min-heap.
        other
            .cost
            .partial_cmp(&self.cost)
            .unwrap_or(Ordering::Equal)
            .then_with(|| other.path.len().cmp(&self.path.len()))
    }
}

fn dijkstra_shortest_path(
    nodes: &HashMap<String, MeshNode>,
    edges: &HashMap<(String, String), EdgeQuality>,
    target_id: &str,
    now_ms: i64,
    banned_edges: &HashSet<(String, String)>,
) -> Option<(f64, ResolvedProxyRoute)> {
    if !nodes.contains_key(target_id) {
        return None;
    }

    // Build adjacency list of currently usable directed edges.
    let mut adj: HashMap<&str, Vec<(&str, f64)>> = HashMap::new();
    for ((from, to), q) in edges {
        if banned_edges.contains(&(from.clone(), to.clone())) {
            continue;
        }
        if !nodes.contains_key(to) {
            continue;
        }
        if from != HOST_NODE_ID {
            let Some(from_node) = nodes.get(from) else {
                continue;
            };
            if !from_node.relay_enabled {
                continue;
            }
        }
        if let Some(cost) = q.routing_cost(now_ms) {
            adj.entry(from.as_str())
                .or_default()
                .push((to.as_str(), cost));
        }
    }

    let mut heap = BinaryHeap::new();
    heap.push(SearchState {
        cost: 0.0,
        path: Vec::new(),
    });
    // Track best cost per (node_id, hop_count) so bounded-hop optimal paths are
    // never pruned by longer suboptimal paths.
    let mut best: HashMap<(String, usize), f64> = HashMap::new();

    while let Some(SearchState { cost, path }) = heap.pop() {
        let current = path.last().map(String::as_str).unwrap_or(HOST_NODE_ID);
        if current == target_id && !path.is_empty() {
            let route = materialize_route(nodes, edges, &path)?;
            return Some((cost, route));
        }
        if path.len() >= MAX_MESH_HOPS {
            continue;
        }
        if let Some(&prev_best) = best.get(&(current.to_string(), path.len()))
            && cost > prev_best + 1e-6
        {
            continue;
        }
        let Some(neighbors) = adj.get(current) else {
            continue;
        };
        for &(next_id, edge_cost) in neighbors {
            if path.iter().any(|p| p == next_id) {
                continue;
            }
            // Intermediate nodes (not target) must allow relaying.
            if next_id != target_id && !nodes.get(next_id).is_some_and(|n| n.relay_enabled) {
                continue;
            }
            let next_cost = cost + edge_cost;
            let next_len = path.len() + 1;
            let key = (next_id.to_string(), next_len);
            if best.get(&key).is_some_and(|&prev| next_cost >= prev - 1e-6) {
                continue;
            }
            best.insert(key, next_cost);
            let mut next_path = path.clone();
            next_path.push(next_id.to_string());
            heap.push(SearchState {
                cost: next_cost,
                path: next_path,
            });
        }
    }

    None
}

fn materialize_route(
    nodes: &HashMap<String, MeshNode>,
    edges: &HashMap<(String, String), EdgeQuality>,
    hop_ids: &[String],
) -> Option<ResolvedProxyRoute> {
    let mut hops = Vec::with_capacity(hop_ids.len());
    let mut hop_labels = Vec::with_capacity(hop_ids.len());
    let mut est_total = 0.0_f64;
    let mut have_all_rtts = true;

    for (idx, id) in hop_ids.iter().enumerate() {
        let node = nodes.get(id)?;
        hops.push(node.config.clone());
        hop_labels.push(node.label.clone());
        let from_id = if idx == 0 {
            HOST_NODE_ID
        } else {
            hop_ids[idx - 1].as_str()
        };
        if let Some(rtt) = edges
            .get(&(from_id.to_string(), id.clone()))
            .and_then(|e| e.ewma_rtt_ms.or_else(|| e.last_rtt_ms.map(|v| v as f64)))
        {
            est_total += rtt;
        } else {
            have_all_rtts = false;
        }
    }

    Some(ResolvedProxyRoute {
        hop_ids: hop_ids.to_vec(),
        hop_labels,
        hops,
        estimated_rtt_ms: if have_all_rtts {
            Some(est_total.round().max(1.0) as u64)
        } else {
            None
        },
    })
}

fn compute_healthy_routes(
    nodes: &HashMap<String, MeshNode>,
    edges: &HashMap<(String, String), EdgeQuality>,
    target_id: &str,
    now_ms: i64,
    max_candidates: usize,
) -> Vec<(f64, ResolvedProxyRoute)> {
    let mut results: Vec<(f64, ResolvedProxyRoute)> = Vec::new();
    let mut seen_paths: HashSet<Vec<String>> = HashSet::new();

    let empty_ban = HashSet::new();
    let Some(primary) = dijkstra_shortest_path(nodes, edges, target_id, now_ms, &empty_ban) else {
        return results;
    };
    seen_paths.insert(primary.1.hop_ids.clone());
    results.push(primary);

    // Simplified Yen-style edge spur discovery: temporarily ban each edge on
    // previously found routes to discover diverse failover routes.
    while results.len() < max_candidates {
        let mut best_alt: Option<(f64, ResolvedProxyRoute)> = None;
        for (_, existing) in &results {
            for idx in 0..existing.hop_ids.len() {
                let from_id = if idx == 0 {
                    HOST_NODE_ID.to_string()
                } else {
                    existing.hop_ids[idx - 1].clone()
                };
                let to_id = existing.hop_ids[idx].clone();
                let mut banned = HashSet::new();
                banned.insert((from_id, to_id));
                if let Some((cost, candidate)) =
                    dijkstra_shortest_path(nodes, edges, target_id, now_ms, &banned)
                {
                    if seen_paths.contains(&candidate.hop_ids) {
                        continue;
                    }
                    let better = match &best_alt {
                        Some((best_c, _)) => cost < *best_c,
                        None => true,
                    };
                    if better {
                        best_alt = Some((cost, candidate));
                    }
                }
            }
        }
        match best_alt {
            Some(alt) => {
                seen_paths.insert(alt.1.hop_ids.clone());
                results.push(alt);
            }
            None => break,
        }
    }

    results
}

/// Computes ordered candidate routes to `target_id`.
///
/// 1. Healthy routes discovered from the topology graph (sorted by cost).
/// 2. Cold-start / recovery fallback: if the direct edge `Host -> target_id`
///    has never been probed yet (or no healthy route currently exists), include
///    direct `[target_id]` as a last-resort attempt so cold starts and post-outage
///    recovery still work automatically while keeping `target_id` as the sole exit.
pub fn compute_candidate_routes(
    nodes: &HashMap<String, MeshNode>,
    edges: &HashMap<(String, String), EdgeQuality>,
    target_id: &str,
    now_ms: i64,
    max_candidates: usize,
) -> Vec<ResolvedProxyRoute> {
    if !nodes.contains_key(target_id) {
        return Vec::new();
    }
    let mut routes: Vec<ResolvedProxyRoute> =
        compute_healthy_routes(nodes, edges, target_id, now_ms, max_candidates)
            .into_iter()
            .map(|(_, r)| r)
            .collect();

    if routes.is_empty() {
        // Cold start or all edges currently in cooldown: try direct to target_id
        // (and if any reachable relay exists, try 2-hop through it as fallback).
        let direct_path = vec![target_id.to_string()];
        if let Some(direct) = materialize_route(nodes, edges, &direct_path) {
            routes.push(direct);
        }
        let mut relay_fallbacks: Vec<(f64, ResolvedProxyRoute)> = Vec::new();
        for node in nodes.values() {
            if node.id == target_id || !node.relay_enabled {
                continue;
            }
            if let Some(q) = edges.get(&(HOST_NODE_ID.to_string(), node.id.clone()))
                && let Some(cost) = q.routing_cost(now_ms)
            {
                let path = vec![node.id.clone(), target_id.to_string()];
                if let Some(r) = materialize_route(nodes, edges, &path) {
                    relay_fallbacks.push((cost, r));
                }
            }
        }
        relay_fallbacks.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal));
        for (_, r) in relay_fallbacks
            .into_iter()
            .take(max_candidates.saturating_sub(routes.len()))
        {
            routes.push(r);
        }
    }

    routes
}

fn build_route_view(
    nodes: &HashMap<String, MeshNode>,
    edges: &HashMap<(String, String), EdgeQuality>,
    target_id: &str,
    now_ms: i64,
) -> Option<ResolvedRouteView> {
    let target = nodes.get(target_id)?;
    let healthy = compute_healthy_routes(nodes, edges, target_id, now_ms, MAX_CANDIDATE_ROUTES);
    if let Some((_, primary)) = healthy.first() {
        let mut hop_views = Vec::with_capacity(primary.hop_ids.len());
        for (idx, hid) in primary.hop_ids.iter().enumerate() {
            let from_id = if idx == 0 {
                HOST_NODE_ID
            } else {
                primary.hop_ids[idx - 1].as_str()
            };
            let edge_rtt = edges
                .get(&(from_id.to_string(), hid.clone()))
                .and_then(|e| {
                    e.ewma_rtt_ms
                        .map(|v| v.round().max(1.0) as u64)
                        .or(e.last_rtt_ms)
                });
            let label = primary
                .hop_labels
                .get(idx)
                .cloned()
                .unwrap_or_else(|| hid.clone());
            hop_views.push(RouteHopView {
                id: hid.clone(),
                label,
                edge_rtt_ms: edge_rtt,
            });
        }
        Some(ResolvedRouteView {
            target_id: target_id.to_string(),
            direct: hop_views.len() == 1,
            hops: hop_views,
            estimated_rtt_ms: primary.estimated_rtt_ms,
            reachable: true,
            alternate_routes_count: healthy.len().saturating_sub(1),
        })
    } else {
        Some(ResolvedRouteView {
            target_id: target_id.to_string(),
            hops: vec![RouteHopView {
                id: target.id.clone(),
                label: target.label.clone(),
                edge_rtt_ms: None,
            }],
            estimated_rtt_ms: None,
            direct: true,
            reachable: false,
            alternate_routes_count: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    fn mk_node(id: &str, label: &str, url: &str, relay_enabled: bool) -> MeshNode {
        MeshNode {
            id: id.to_string(),
            label: label.to_string(),
            config: UpstreamProxyConfig::parse(url).unwrap(),
            relay_enabled,
        }
    }

    fn mk_ok_edge(from: &str, to: &str, rtt_ms: u64, now_ms: i64) -> EdgeQuality {
        let mut e = EdgeQuality::new(from, to);
        e.record_success(rtt_ms, now_ms);
        e
    }

    #[test]
    fn prefers_fast_two_hop_relay_over_slow_direct_and_keeps_direct_as_failover() {
        let now = now_unix_ms();
        let mesh = ProxyMesh::in_memory(vec![
            mk_node("hk", "HK Relay", "http://10.0.0.1:8080", true),
            mk_node("us", "Hobo US Home", "https://10.0.0.2:443", false),
        ]);
        // Direct Host -> US is very slow (5557ms), while Host -> HK (35ms) -> US (160ms) is fast.
        mesh.seed_edge(mk_ok_edge(HOST_NODE_ID, "us", 5557, now));
        mesh.seed_edge(mk_ok_edge(HOST_NODE_ID, "hk", 35, now));
        mesh.seed_edge(mk_ok_edge("hk", "us", 160, now));

        let routes = mesh.candidate_routes("us");
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].hop_ids, vec!["hk", "us"]);
        assert_eq!(routes[0].estimated_rtt_ms, Some(195));
        assert_eq!(routes[1].hop_ids, vec!["us"]);

        // Runtime failure on hk -> us immediately cools down hk -> us and fails over to direct.
        mesh.record_edge_failure("hk", "us", "connection reset");
        let after_fail = mesh.candidate_routes("us");
        assert_eq!(after_fail[0].hop_ids, vec!["us"]);
    }

    #[test]
    fn discovers_three_hop_path_and_respects_relay_enabled_flag() {
        let now = now_unix_ms();
        let mesh = ProxyMesh::in_memory(vec![
            mk_node("r1", "Relay 1", "http://10.0.0.1:8080", true),
            mk_node("r2", "Relay 2", "http://10.0.0.2:8080", true),
            mk_node("no_relay", "Exit Only", "http://10.0.0.3:8080", false),
            mk_node("exit", "Target Exit", "https://10.0.0.4:443", false),
        ]);
        // Fast shortcut through `no_relay` must NOT be used because relay_enabled = false.
        mesh.seed_edge(mk_ok_edge(HOST_NODE_ID, "no_relay", 10, now));
        mesh.seed_edge(mk_ok_edge("no_relay", "exit", 10, now));

        // 3-hop chain Host -> r1 -> r2 -> exit is valid.
        mesh.seed_edge(mk_ok_edge(HOST_NODE_ID, "r1", 20, now));
        mesh.seed_edge(mk_ok_edge("r1", "r2", 30, now));
        mesh.seed_edge(mk_ok_edge("r2", "exit", 40, now));

        let routes = mesh.candidate_routes("exit");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].hop_ids, vec!["r1", "r2", "exit"]);
        assert_eq!(routes[0].estimated_rtt_ms, Some(90));

        // Target `no_relay` itself is still reachable as a final exit.
        let exit_only_routes = mesh.candidate_routes("no_relay");
        assert_eq!(exit_only_routes[0].hop_ids, vec!["no_relay"]);
    }

    #[tokio::test]
    async fn refresh_topology_probes_real_local_mesh_and_routes_around_unreachable_direct_edge() {
        async fn spawn_connect_proxy() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(stream);
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                        loop {
                            let mut hdr = String::new();
                            if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                                || hdr == "\r\n"
                                || hdr == "\n"
                            {
                                break;
                            }
                        }
                        if let Ok(mut upstream) = TcpStream::connect(&target).await {
                            let _ = reader
                                .get_mut()
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await;
                            let _ = tokio::io::copy_bidirectional(&mut reader, &mut upstream).await;
                        }
                    });
                }
            });
            (addr, handle)
        }

        let (p1_addr, h1) = spawn_connect_proxy().await;
        let (p2_addr, h2) = spawn_connect_proxy().await;

        let mesh = ProxyMesh::in_memory(vec![
            mk_node("p1", "Relay P1", &format!("http://{p1_addr}"), true),
            mk_node("p2", "Exit P2", &format!("http://{p2_addr}"), true),
        ]);

        let snap = mesh.refresh_topology().await;
        assert_eq!(snap.nodes.len(), 2);
        // Should probe Host->p1, Host->p2, p1->p2, p2->p1 = 4 edges.
        assert_eq!(snap.edges.len(), 4);
        assert!(snap.edges.iter().all(|e| e.reachable));

        // Now mark Host->p2 failed; mesh should automatically route Host->p1->p2!
        mesh.record_edge_failure(HOST_NODE_ID, "p2", "simulated GFW drop");
        let routes = mesh.candidate_routes("p2");
        assert!(!routes.is_empty());
        assert_eq!(routes[0].hop_ids, vec!["p1", "p2"]);

        h1.abort();
        h2.abort();
    }
}
