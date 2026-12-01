import pytest

from cloudaudit.models import Section
from cloudaudit.registry import check, get_checks


def test_every_section_has_at_least_one_check():
    covered = {c.meta.section for c in get_checks()}
    assert covered == set(Section)


def test_checks_sorted_by_cis_id():
    ids = [c.meta.cis_id for c in get_checks()]
    assert ids == sorted(ids, key=lambda s: [int(p) for p in s.split(".")])


def test_filter_by_section():
    assert all(c.meta.section is Section.IAM for c in get_checks(sections=[Section.IAM]))


def test_duplicate_id_rejected():
    get_checks()  # make sure built-ins are loaded
    with pytest.raises(ValueError):
        check(cis_id="1.4", title="dup", section=Section.IAM,
              severity="low", remediation="")(lambda ctx: [])
