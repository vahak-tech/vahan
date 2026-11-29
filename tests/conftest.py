import pytest
from site_helpers import Site


@pytest.fixture
def site():
    running = Site()
    yield running
    running.close()
