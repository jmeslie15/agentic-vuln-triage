"""The agents, and the graph that runs them.

Six nodes and one state machine. :mod:`bulwark.agents.graph` is the file to
read first — its edges are the diagram, and every other module here is one node
in it.

The division of labour is the same one the whole project rests on: the
deterministic layers decide *what is true* — which CVEs apply, what each pair
scores, how many engineer-hours a fix costs — and the models decide *what it
means and what to do about it*. Every node here that talks to a model validates
what comes back and records what it refused, because a model that fails
validation is a measurement rather than an error.
"""

from bulwark.agents.analyst import Analyst, BusinessAssessment
from bulwark.agents.backend import ChatBackend, LangChainChatBackend, load_prompt
from bulwark.agents.correlator import (
    CorrelationReport,
    Correlator,
    Intelligence,
    LLMConsultation,
)
from bulwark.agents.critic import Critic, CriticVerdict, Objection, Verdict
from bulwark.agents.graph import TriageDependencies, TriageGraph, build_graph
from bulwark.agents.planner import (
    Planner,
    RemediationPlan,
    ScheduledWindow,
    UnscheduledWork,
    WorkItem,
)
from bulwark.agents.researcher import DiscardedFinding, Finding, Researcher, ResearchResult
from bulwark.agents.state import STATE_VERSION, ResearchedItem, TriageState, initial_state
from bulwark.agents.supervisor import InventoryFilter, Supervisor, Task, TaskList

__all__ = [
    "STATE_VERSION",
    "Analyst",
    "BusinessAssessment",
    "ChatBackend",
    "CorrelationReport",
    "Correlator",
    "Critic",
    "CriticVerdict",
    "DiscardedFinding",
    "Finding",
    "Intelligence",
    "InventoryFilter",
    "LLMConsultation",
    "LangChainChatBackend",
    "Objection",
    "Planner",
    "RemediationPlan",
    "ResearchResult",
    "ResearchedItem",
    "Researcher",
    "ScheduledWindow",
    "Supervisor",
    "Task",
    "TaskList",
    "TriageDependencies",
    "TriageGraph",
    "TriageState",
    "UnscheduledWork",
    "Verdict",
    "WorkItem",
    "build_graph",
    "initial_state",
    "load_prompt",
]
