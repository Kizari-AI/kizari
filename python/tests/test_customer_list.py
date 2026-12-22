"""A company's own list of end customers, read from CSV for `kizari customers sync`."""

from __future__ import annotations

import pytest

from kizari.cli import main
from kizari.customer_list import read_customer_csv
from kizari.customers import CustomerError, customer_key

SALT = b"kizari-test-salt-0001"


def test_rows_from_a_csv_with_names_segments_and_attributes():
    rows = read_customer_csv(
        "id,account,kind,name,external_ref,segment,attr:plan,attr:region\n"
        "acct_acme,,organisation,Acme Corp,cus_123,enterprise,gold,eu\n"
        "u_991,acct_acme,,Ana,,,,\n"
        ",,,,,,,\n")
    assert rows == [
        {"id": "acct_acme", "kind": "organisation", "name": "Acme Corp", "external_ref": "cus_123",
         "segment": "enterprise", "attributes": {"plan": "gold", "region": "eu"}},
        {"id": "u_991", "account": "acct_acme", "name": "Ana"},
    ]


def test_with_a_salt_ids_and_accounts_become_the_recorders_keys_and_raw_ids_stay_here():
    rows = read_customer_csv("\ufeffid,account,name\nu_991,acct_acmé,Ana\n", SALT)
    assert rows == [{"id": "h1:a22e7629a214ec07d63d4f366f1ab347bc6e2091b0088842292deb6a6485227f",
                     "account": "h1:9bf090afa44bbf03f564983d6fa968c6859cf2004895d76ec622179c8cc13e3d",
                     "hashed": True, "name": "Ana"}]
    assert rows[0]["id"] == customer_key("u_991", SALT)
    assert "u_991" not in str(rows) and "acct_acmé" not in str(rows)


@pytest.mark.parametrize("text, says", [
    ("", "empty"),
    ("name\nAna\n", "id column"),
    ("id,colour\nu_1,red\n", "unknown column 'colour'"),
    ("id,attr:\nu_1,x\n", "needs a name"),
    ("id,kind\nu_1,robot\n", "line 2: kind is organisation or person"),
    ("id\n" + "x" * 129 + "\n", "line 2"),
    ("id,name\nu_1,Ana,extra\n", "more cells than columns"),
    ("id\n\n", "no rows"),
])
def test_a_bad_file_names_the_problem(text, says):
    with pytest.raises(CustomerError, match=says):
        read_customer_csv(text)


def test_sync_reads_the_file_before_it_needs_a_login(tmp_path, monkeypatch, capsys):
    f = tmp_path / "c.csv"
    f.write_text("id,colour\nu_1,red\n")
    assert main(["customers", "sync", str(f)]) == 2
    assert "unknown column" in capsys.readouterr().err
    f.write_text("id\nu_1\n")
    monkeypatch.delenv("KIZARI_CUSTOMER_SALT", raising=False)
    assert main(["customers", "sync", str(f), "--hash"]) == 2
    assert "--hash needs the salt" in capsys.readouterr().err
