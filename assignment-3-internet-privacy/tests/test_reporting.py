from pathlib import Path
import csv
import pytest

from src.reporting import read_mapping, sync_mapping, mapping_problems, render_company_table, COLUMNS


def test_mapping_new_names_empty_and_stable_order(tmp_path):
    path = tmp_path / 'mapping.csv'
    result = sync_mapping(path, ['a.example', 'b.example'])
    assert list(result) == ['a.example', 'b.example']
    assert result['a.example']['owning_company'] == ''
    assert path.is_file()


def test_mapping_preserves_human_review_without_guesswork(tmp_path):
    path = tmp_path / 'mapping.csv'
    sync_mapping(path, ['a.example'])
    data = read_mapping(path)
    data['a.example'].update(owning_company='Example Operator', party='first',
                             verification_source='Official operator website')
    with path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(data.values())
    updated = sync_mapping(path, ['a.example', 'new.example'])
    assert updated['a.example']['owning_company'] == 'Example Operator'
    assert updated['new.example']['owning_company'] == ''


def test_render_requires_all_rows_and_sources(tmp_path):
    path = tmp_path / 'mapping.csv'
    mapping = sync_mapping(path, ['a.example'])
    with pytest.raises(ValueError, match='Complete/verify'):
        render_company_table(['a.example'], mapping)
    mapping['a.example'].update(owning_company='Owner', party='first',
                                verification_source='Official documentation')
    table = render_company_table(['a.example'], mapping)
    assert '| `a.example` | Owner | first |' in table
    assert '**Distinct queried hostnames:** 1' in table
    assert '**Distinct attributed companies:** 1' in table


def test_multiple_subdomains_share_one_company_case_insensitively():
    names = ['a.example', 'b.example']
    mapping = {n: {'owning_company': company, 'party': 'third',
                   'verification_source': 'Owned by service provider'}
               for n, company in zip(names, ['Company', 'COMPANY'])}
    assert 'Distinct attributed companies:** 1' in render_company_table(names, mapping)


def test_extraneous_domain_is_flagged():
    row = {'owning_company': 'Owner', 'party': 'third', 'verification_source': 'Source'}
    errors = mapping_problems(['a.example'], {'a.example': row, 'b.example': row})
    assert any('not present in capture' in error for error in errors)
