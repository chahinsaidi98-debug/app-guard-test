import pytest

@pytest.mark.skip
def test_sum():
    assert 1 + 1 == 2

try:
    pass
except:
    pass
