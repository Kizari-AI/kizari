import pytest

from kizari import LocalSigner
from kizari_runs import build_run


@pytest.fixture(scope="session")
def signer():
    return LocalSigner.from_seed(bytes(range(32)))


@pytest.fixture(scope="session")
def attacker():
    return LocalSigner.from_seed(bytes(range(1, 33)))


@pytest.fixture()
def run(signer):
    return build_run(signer)
