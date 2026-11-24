"""BUG-09: Studio/OpenAPI must not require internal state fields."""
from orchestrator.schemas import CaseInputState
from orchestrator.state import CaseState


def test_case_state_fields_are_not_all_required():
    assert CaseState.__total__ is False


def test_input_schema_has_no_required_fields():
    required = [name for name, field in CaseInputState.model_fields.items() if field.is_required()]
    assert required == []
