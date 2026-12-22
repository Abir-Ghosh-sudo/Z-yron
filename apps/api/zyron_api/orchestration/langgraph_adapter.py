"""Optional LangGraph StateGraph adapter for the orchestration engine."""
from __future__ import annotations
from typing import Any, TypedDict
from zyron_api.orchestration.engine import AgentExecutor, OrchestrationEngine
from zyron_api.orchestration.models import WorkflowPlan

class GraphState(TypedDict, total=False):
    plan: WorkflowPlan
    executor_map: dict[str, AgentExecutor]
    result: dict[str, Any]

def build_langgraph_workflow():
    """Compile schedule/recovery as a LangGraph StateGraph when runtime is installed."""
    try:
        from langgraph.graph import END, START, StateGraph
    except ImportError as exc:
        raise RuntimeError("LangGraph is not installed; install the orchestration runtime dependency.") from exc
    async def schedule(state: GraphState) -> GraphState:
        result = await OrchestrationEngine(state["executor_map"]).run(state["plan"])
        return {"result":{"workflow_id":result.workflow_id,"scope_snapshot_id":result.scope_snapshot_id,"results":{key:{"agent_id":item.agent_id,"status":item.status.value,"attempt":item.attempt,"output":item.output,"error_code":item.error_code,"duration_ms":item.duration_ms} for key,item in result.results.items()},"events":result.events}}
    graph = StateGraph(GraphState)
    graph.add_node("schedule_and_recover", schedule)
    graph.add_edge(START, "schedule_and_recover")
    graph.add_edge("schedule_and_recover", END)
    return graph.compile()
