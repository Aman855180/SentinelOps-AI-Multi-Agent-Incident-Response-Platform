"""
graph.py
--------
Wires the 9-agent SRE workflow into a LangGraph `StateGraph` with:
- Incident Ingestion & Deduplication (`ingestion`)
- Triage & Dynamic Investigation Planning (`triage`)
- Parallel Investigation Branches via LangGraph `Send(...)` (`log_investigator`,
  `metrics_investigator`, `dependency_investigator`, `deployment_investigator`,
  `historical_investigator`)
- Evidence-Grounded RCA with Conditional Follow-Up Loop (`diagnosis_agent`)
- Remediation Planner + Reflection/Critic Pass (`decision` -> `reflection`)
- Deterministic Policy & Safety Gate (`policy`) with HITL checkpoint pause/resume
- Guarded Execution (`execution`), Independent Verification (`verification`)
  with bounded reinvestigation loop, and Post-Incident Reporting (`report`)
"""

from __future__ import annotations

from functools import partial
from typing import Any, Iterator, Optional

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, StateGraph
from langgraph.types import Send

from adapters.base import AdapterMode
from adapters.registry import AdapterBundle, create_adapter_bundle, create_adapter_bundle_from_env
from agents import (
    MAX_INVESTIGATION_ROUNDS,
    MAX_REMEDIATION_LOOPS,
    execution_agent,
    ingestion_agent,
    planner_agent,
    policy_agent,
    rca_agent,
    reflection_agent,
    report_agent,
    triage_agent,
    verification_agent,
)
from investigators import (
    INVESTIGATOR_NODES,
    dependency_investigator,
    deployment_investigator,
    historical_investigator,
    log_investigator,
    metrics_investigator,
)
from llm_client import BaseLLMClient
from memory import IncidentMemoryStore
from policy import ApprovalRecord, PolicyConfig, validate_approver_identity
from state import IncidentState, IncidentStatus
from tools import (
    SimulationContext,
    create_simulation_context,
    get_current_simulation_context,
    simulation_context,
)


def _route_after_ingestion(state: IncidentState) -> str:
    if state.get("is_duplicate") or state.get("status") == IncidentStatus.DUPLICATE.value:
        return "report"
    return "triage"


def _route_after_triage(state: IncidentState) -> list[Send]:
    plan = [n for n in (state.get("investigation_plan") or []) if n in INVESTIGATOR_NODES]
    if not plan:
        plan = ["log_investigator", "metrics_investigator", "dependency_investigator"]
    return [Send(node_name, state) for node_name in plan]


def _route_after_rca(state: IncidentState) -> str | list[Send]:
    status = state.get("status")
    if status == IncidentStatus.INVESTIGATING.value:
        plan = [n for n in (state.get("investigation_plan") or []) if n in INVESTIGATOR_NODES]
        if plan:
            return [Send(node_name, state) for node_name in plan]
    if status == IncidentStatus.CORRELATED.value:
        return "report"
    if status == IncidentStatus.VERIFYING.value:
        return "verification"
    return "decision"


def _route_after_policy(state: IncidentState) -> str:
    status = state.get("status")
    if status == IncidentStatus.AWAITING_APPROVAL.value:
        return "awaiting_approval"
    if status in (IncidentStatus.ESCALATED.value, IncidentStatus.FAILED.value):
        return "report"
    if (state.get("policy_decision") or {}).get("allowed"):
        return "execution"
    return "report"


def _route_after_execution(state: IncidentState) -> str:
    if state.get("status") == IncidentStatus.ESCALATED.value:
        return "report"
    if (state.get("chosen_action") or {}).get("action") == "page_oncall":
        return "report"
    return "verification"


def _route_after_verification(
    state: IncidentState,
    max_remediation_loops: int = MAX_REMEDIATION_LOOPS,
) -> str:
    status = state.get("status")
    if status in (
        IncidentStatus.RESOLVED.value,
        IncidentStatus.ESCALATED.value,
        IncidentStatus.FAILED.value,
    ):
        return "report"
    if (
        status == IncidentStatus.REINVESTIGATING.value
        and state.get("remediation_loops", 0) < max_remediation_loops
    ):
        return "diagnosis_agent"
    return "report"


class IncidentGraph:
    """
    Wrapper around LangGraph's compiled graph that ensures every invocation
    runs with an isolated `SimulationContext`, `AdapterBundle`, `PolicyConfig`,
    `IncidentMemoryStore`, and injected `llm_client`.
    """

    def __init__(
        self,
        compiled_graph: Any,
        llm_client: Optional[BaseLLMClient] = None,
        policy_config: Optional[PolicyConfig] = None,
        adapter_bundle: Optional[AdapterBundle] = None,
        adapter_mode: AdapterMode = "simulation",
        memory_store: Optional[IncidentMemoryStore] = None,
        max_remediation_loops: int = MAX_REMEDIATION_LOOPS,
    ) -> None:
        self.compiled = compiled_graph
        self.llm_client = llm_client
        self.policy_config = policy_config
        self.adapter_bundle = adapter_bundle
        self.adapter_mode = adapter_mode
        self.memory_store = memory_store
        self.max_remediation_loops = max_remediation_loops

    def _prepare_run(
        self,
        input_state: Optional[IncidentState],
        config: Optional[RunnableConfig],
    ) -> tuple[dict[str, Any], Optional[SimulationContext]]:
        merged_config: dict[str, Any] = dict(config or {})
        configurable = dict(merged_config.get("configurable") or {})
        if self.llm_client is not None and "llm_client" not in configurable:
            configurable["llm_client"] = self.llm_client
        if self.policy_config is not None and "policy_config" not in configurable:
            configurable["policy_config"] = self.policy_config
        if self.memory_store is not None and "memory_store" not in configurable:
            configurable["memory_store"] = self.memory_store
        if "max_remediation_loops" not in configurable:
            configurable["max_remediation_loops"] = self.max_remediation_loops

        if isinstance(input_state, dict) and not input_state.get("thread_id") and configurable.get("thread_id"):
            input_state = {**input_state, "thread_id": str(configurable["thread_id"])}

        existing_bundle: Optional[AdapterBundle] = configurable.get("adapter_bundle") or self.adapter_bundle
        effective_mode: AdapterMode = existing_bundle.mode if existing_bundle is not None else self.adapter_mode

        sim_ctx: Optional[SimulationContext] = None
        if effective_mode == "simulation":
            sim_ctx = configurable.get("sim_context")
            if sim_ctx is None:
                sim_ctx = get_current_simulation_context()
            if sim_ctx is None:
                alert = input_state.get("alert") if isinstance(input_state, dict) else None
                sim_ctx = create_simulation_context(alert=alert)
            elif isinstance(input_state, dict) and input_state.get("alert"):
                sim_ctx.seed_alert(input_state["alert"])

        if "adapter_bundle" not in configurable:
            if self.adapter_bundle is not None:
                configurable["adapter_bundle"] = self.adapter_bundle
            else:
                run_id = str(configurable.get("thread_id") or "default")
                if self.adapter_mode == "integration":
                    configurable["adapter_bundle"] = create_adapter_bundle_from_env(
                        mode="integration",
                        run_id=run_id,
                    )
                else:
                    configurable["adapter_bundle"] = create_adapter_bundle(
                        mode=self.adapter_mode,
                        sim_context=sim_ctx,
                        run_id=run_id,
                    )

        merged_config["configurable"] = configurable
        return merged_config, sim_ctx

    def invoke(
        self,
        input_state: Optional[IncidentState],
        config: Optional[RunnableConfig] = None,
        **kwargs: Any,
    ) -> IncidentState:
        merged_config, sim_ctx = self._prepare_run(input_state, config)
        if sim_ctx is not None:
            with simulation_context(sim_ctx):
                return self.compiled.invoke(input_state, config=merged_config, **kwargs)
        return self.compiled.invoke(input_state, config=merged_config, **kwargs)

    def stream(
        self,
        input_state: Optional[IncidentState],
        config: Optional[RunnableConfig] = None,
        **kwargs: Any,
    ) -> Iterator[Any]:
        merged_config, sim_ctx = self._prepare_run(input_state, config)
        if sim_ctx is not None:
            with simulation_context(sim_ctx):
                yield from self.compiled.stream(input_state, config=merged_config, **kwargs)
        else:
            yield from self.compiled.stream(input_state, config=merged_config, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.compiled, name)


def resume_with_approval(
    graph: IncidentGraph,
    thread_id: str,
    *,
    approved: bool,
    approver: str,
    reason: str = "",
    config: Optional[RunnableConfig] = None,
) -> IncidentState:
    """
    Resume a paused `AWAITING_APPROVAL` incident from its LangGraph checkpoint
    after recording a single-use, context-bound human approval or rejection.
    """
    base_cfg: dict[str, Any] = dict(config or {})
    configurable = dict(base_cfg.get("configurable") or {})
    configurable["thread_id"] = thread_id
    base_cfg["configurable"] = configurable

    effective_policy = configurable.get("policy_config") or graph.policy_config or PolicyConfig()
    ok_user, user_msg = validate_approver_identity(approver, effective_policy)
    if not ok_user:
        raise ValueError(user_msg)

    snapshot = graph.get_state(base_cfg)
    state_values = snapshot.values or {}
    if state_values.get("status") != IncidentStatus.AWAITING_APPROVAL.value:
        raise ValueError(
            f"Thread '{thread_id}' is not awaiting approval (status={state_values.get('status')})."
        )
    pending = state_values.get("pending_approval") or {}
    if not pending.get("approval_id") or not pending.get("action_digest"):
        raise ValueError("Pending approval ticket is missing cryptographic/context binding fields.")

    record = ApprovalRecord(
        approval_id=str(pending["approval_id"]),
        incident_id=str(pending["incident_id"]),
        thread_id=str(pending["thread_id"]),
        service=str(pending["service"]),
        action=str(pending["action"]),
        arguments=dict(pending.get("arguments") or {}),
        remediation_loop=int(pending.get("remediation_loop", 0)),
        action_digest=str(pending["action_digest"]),
        approved=approved,
        approver=approver.strip(),
        reason=reason,
    )

    graph.update_state(
        base_cfg,
        {
            "thread_id": thread_id,
            "approval_decision": "approved" if approved else "rejected",
            "approval_history": [record.model_dump()],
        },
        as_node="reflection",
    )

    existing_bundle: Optional[AdapterBundle] = configurable.get("adapter_bundle") or graph.adapter_bundle
    effective_mode = existing_bundle.mode if existing_bundle is not None else graph.adapter_mode
    if effective_mode == "simulation" and "sim_context" not in configurable and state_values.get("alert"):
        configurable["sim_context"] = create_simulation_context(alert=state_values["alert"])
        base_cfg["configurable"] = configurable

    return graph.invoke(None, config=base_cfg)


def build_graph(
    checkpointer: Optional[MemorySaver] = None,
    llm_client: Optional[BaseLLMClient] = None,
    policy_config: Optional[PolicyConfig] = None,
    adapter_bundle: Optional[AdapterBundle] = None,
    adapter_mode: AdapterMode = "simulation",
    memory_store: Optional[IncidentMemoryStore] = None,
    max_remediation_loops: int = MAX_REMEDIATION_LOOPS,
    max_investigation_rounds: int = MAX_INVESTIGATION_ROUNDS,
) -> IncidentGraph:
    graph = StateGraph(IncidentState)

    graph.add_node("ingestion", partial(ingestion_agent, memory_store=memory_store))
    graph.add_node("triage", partial(triage_agent, llm_client=llm_client))

    # 5 parallel specialized investigators
    graph.add_node("log_investigator", partial(log_investigator, adapter_bundle=adapter_bundle))
    graph.add_node("metrics_investigator", partial(metrics_investigator, adapter_bundle=adapter_bundle))
    graph.add_node("dependency_investigator", partial(dependency_investigator, adapter_bundle=adapter_bundle))
    graph.add_node("deployment_investigator", partial(deployment_investigator, adapter_bundle=adapter_bundle))
    graph.add_node("historical_investigator", partial(historical_investigator, memory_store=memory_store))

    graph.add_node(
        "diagnosis_agent",
        partial(
            rca_agent,
            llm_client=llm_client,
            adapter_bundle=adapter_bundle,
            max_investigation_rounds=max_investigation_rounds,
        ),
    )
    graph.add_node("decision", partial(planner_agent, llm_client=llm_client))
    graph.add_node("reflection", partial(reflection_agent, llm_client=llm_client))
    graph.add_node("policy", partial(policy_agent, policy_config=policy_config, adapter_bundle=adapter_bundle))
    graph.add_node("execution", partial(execution_agent, adapter_bundle=adapter_bundle))
    graph.add_node(
        "verification",
        partial(verification_agent, max_remediation_loops=max_remediation_loops, adapter_bundle=adapter_bundle),
    )
    graph.add_node("report", partial(report_agent, llm_client=llm_client, memory_store=memory_store))

    graph.set_entry_point("ingestion")
    graph.add_conditional_edges(
        "ingestion",
        _route_after_ingestion,
        {"triage": "triage", "report": "report"},
    )
    graph.add_conditional_edges("triage", _route_after_triage, list(INVESTIGATOR_NODES))

    for inv_node in INVESTIGATOR_NODES:
        graph.add_edge(inv_node, "diagnosis_agent")

    graph.add_conditional_edges(
        "diagnosis_agent",
        _route_after_rca,
        ["decision", "verification", "report", *INVESTIGATOR_NODES],
    )
    graph.add_edge("decision", "reflection")
    graph.add_edge("reflection", "policy")
    graph.add_conditional_edges(
        "policy",
        _route_after_policy,
        {
            "execution": "execution",
            "awaiting_approval": END,
            "report": "report",
        },
    )
    graph.add_conditional_edges(
        "execution",
        _route_after_execution,
        {"report": "report", "verification": "verification"},
    )
    graph.add_conditional_edges(
        "verification",
        partial(_route_after_verification, max_remediation_loops=max_remediation_loops),
        {"report": "report", "diagnosis_agent": "diagnosis_agent"},
    )
    graph.add_edge("report", END)

    compiled = graph.compile(checkpointer=checkpointer or MemorySaver())
    return IncidentGraph(
        compiled,
        llm_client=llm_client,
        policy_config=policy_config,
        adapter_bundle=adapter_bundle,
        adapter_mode=adapter_mode,
        memory_store=memory_store,
        max_remediation_loops=max_remediation_loops,
    )
