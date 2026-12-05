"""Curated ownership table support. Company names are NEVER inferred here."""
from __future__ import annotations

import csv
from pathlib import Path

COLUMNS = ['hostname', 'owning_company', 'party', 'verification_source', 'purpose_or_notes']


def read_mapping(path: Path) -> dict[str, dict[str, str]]:
    if not path.exists():
        return {}
    with path.open(newline='', encoding='utf-8-sig') as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != COLUMNS:
            raise ValueError(f'{path} must have CSV columns: {", ".join(COLUMNS)}')
        output: dict[str, dict[str, str]] = {}
        for row in reader:
            name = (row['hostname'] or '').strip().lower().rstrip('.')
            if not name:
                continue
            if name in output:
                raise ValueError(f'Duplicate mapping for {name}')
            output[name] = {key: (row.get(key) or '').strip() for key in COLUMNS}
        return output


def sync_mapping(path: Path, names: list[str]) -> dict[str, dict[str, str]]:
    """Add missing names without destroying human-verified attributions."""
    prior = read_mapping(path)
    output = {
        name: prior.get(name, {
            'hostname': name, 'owning_company': '', 'party': '',
            'verification_source': '', 'purpose_or_notes': '',
        }) for name in names
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', newline='', encoding='utf-8') as stream:
        writer = csv.DictWriter(stream, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(output.values())
    return output


def mapping_problems(names: list[str], mapping: dict[str, dict[str, str]]) -> list[str]:
    problems: list[str] = []
    for name in names:
        entry = mapping.get(name)
        if not entry:
            problems.append(f'{name}: missing row')
            continue
        if not entry['owning_company']:
            problems.append(f'{name}: missing owning company')
        if entry['party'].lower() not in {'first', 'third'}:
            problems.append(f'{name}: party must be first or third')
        if not entry['verification_source']:
            problems.append(f'{name}: missing source for attribution')
    extras = set(mapping) - set(names)
    if extras:
        problems.append('Mapping contains hostnames not present in capture: ' + ', '.join(sorted(extras)))
    return problems


def render_company_table(names: list[str], mapping: dict[str, dict[str, str]]) -> str:
    problems = mapping_problems(names, mapping)
    if problems:
        raise ValueError('Complete/verify the mapping before counting companies:\n- ' + '\n- '.join(problems))
    lines = ['| Queried hostname | Owning company | First/third party |',
             '|---|---|---|']
    for name in names:
        row = mapping[name]
        company = row['owning_company'].replace('|', r'\|')
        lines.append(f'| `{name}` | {company} | {row["party"].lower()} |')
    companies = {mapping[name]['owning_company'].strip().casefold() for name in names}
    lines += [f'\n**Distinct queried hostnames:** {len(names)}',
              f'**Distinct attributed companies:** {len(companies)}']
    return '\n'.join(lines) + '\n'
