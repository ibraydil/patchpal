import asyncio
import logging
from pathlib import Path

from google.adk.agents import LlmAgent, RunConfig
from google.adk.agents.context import Context
from google.adk.models.base_llm import BaseLlm
from google.adk.runners import InMemoryRunner
from google.adk.workflow import Workflow
from google.genai import types
from pydantic import BaseModel, ValidationError

from patchpal.agents.investigate import VulnerableSymbols, accepted_symbols
from patchpal.agents.llm import MAX_CALLS_PER_RUN, SYSTEM_INSTRUCTION, AgentTeam, CallBudget
from patchpal.agents.tools import ReadOnlyTools
from patchpal.agents.triage import (
    TriageResult,
    build_prompt,
    checked_result,
    known_facts,
    rule_based_triage,
)
from patchpal.models import Finding
from patchpal.pipeline import apply_rules, apply_triage

logger = logging.getLogger("patchpal")

APP_NAME = "patchpal"
USER_ID = "patchpal"
MAX_CALLS_PER_FINDING = 8

INVESTIGATE_INSTRUCTION = SYSTEM_INSTRUCTION + (
    " Name the functions, methods or classes of the package that the advisory says are "
    "vulnerable. Tools: get_advisory() returns the advisory text. search_repository(symbol) "
    "returns file:line matches of a name in the repository. read_file_excerpt(path, line) "
    "returns the lines around a match. Use names exactly as they appear in the advisory. "
    "Return an empty list if the advisory does not name any."
)


class AdkTeam(AgentTeam):
    def __init__(self, model: str | BaseLlm, max_calls: int = MAX_CALLS_PER_RUN):
        self.model = model
        self.budget = CallBudget(max_calls)

    def analyze(self, repo: Path, finding: Finding) -> None:
        try:
            state = asyncio.run(self.run_workflow(repo, finding))
        except Exception as error:
            logger.warning("ADK agents failed, using rules: %s", error)
            state = {}
        if finding.assessment is None:
            apply_rules(repo, finding, [])
        apply_triage(finding, *final_triage(state.get("triage"), finding))

    async def run_workflow(self, repo: Path, finding: Finding) -> dict:
        runner = InMemoryRunner(node=self.build_workflow(repo, finding), app_name=APP_NAME)
        session = await runner.session_service.create_session(app_name=APP_NAME, user_id=USER_ID)
        events = runner.run_async(
            user_id=USER_ID,
            session_id=session.id,
            new_message=types.Content(role="user", parts=[types.Part(text=task(finding))]),
            run_config=RunConfig(max_llm_calls=MAX_CALLS_PER_FINDING),
        )
        async for _ in events:
            pass
        session = await runner.session_service.get_session(
            app_name=APP_NAME, user_id=USER_ID, session_id=session.id
        )
        return session.state

    def build_workflow(self, repo: Path, finding: Finding) -> Workflow:
        def decide_priority(ctx: Context) -> str:
            symbols = parse(ctx.state.get("symbols"), VulnerableSymbols)
            found = accepted_symbols(symbols.symbols, finding.advisory) if symbols else []
            apply_rules(repo, finding, found)
            return build_prompt(finding, known_facts(finding))

        steps = (
            "START",
            self.investigate_agent(ReadOnlyTools(repo, finding)),
            decide_priority,
            self.triage_agent(),
        )
        return Workflow(name="patchpal_coordinator", edges=[steps])

    def investigate_agent(self, tools: ReadOnlyTools) -> LlmAgent:
        return LlmAgent(
            name="investigate",
            model=self.model,
            instruction=INVESTIGATE_INSTRUCTION,
            tools=tools.all(),
            output_schema=VulnerableSymbols,
            output_key="symbols",
            generate_content_config=types.GenerateContentConfig(temperature=0),
            before_model_callback=self.spend_budget,
        )

    def triage_agent(self) -> LlmAgent:
        return LlmAgent(
            name="triage",
            model=self.model,
            instruction=SYSTEM_INSTRUCTION,
            include_contents="none",
            output_schema=TriageResult,
            output_key="triage",
            generate_content_config=types.GenerateContentConfig(temperature=0),
            before_model_callback=self.spend_budget,
        )

    def spend_budget(self, callback_context, llm_request) -> None:
        self.budget.spend()


def task(finding: Finding) -> str:
    return (
        f"Investigate {finding.dependency.name} {finding.dependency.version} "
        f"for advisory {finding.advisory.id}."
    )


def final_triage(answer: object, finding: Finding) -> tuple[TriageResult, str]:
    result = parse(answer, TriageResult)
    checked = checked_result(result, finding) if result else None
    if checked is None:
        return rule_based_triage(finding), "rules"
    return checked, "llm"


def parse[T: BaseModel](answer: object, schema: type[T]) -> T | None:
    try:
        if isinstance(answer, str):
            return schema.model_validate_json(answer)
        return schema.model_validate(answer)
    except ValidationError:
        return None
