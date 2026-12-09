import json

import pytest

from mitre import mitre_loader


@pytest.fixture
def sample_attack_dataset(tmp_path, monkeypatch):
    """Create a synthetic ATT&CK dataset for testing."""

    dataset = {
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--001",
                "name": "Brute Force",
                "description": "Adversaries may use brute force.",
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": "T1110",
                    }
                ],
                "kill_chain_phases": [
                    {
                        "kill_chain_name": "mitre-attack",
                        "phase_name": "credential-access",
                    }
                ],
                "x_mitre_platforms": [
                    "macOS",
                    "Linux",
                    "Windows",
                ],
                "x_mitre_is_subtechnique": False,
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--002",
                "name": "Spearphishing Attachment",
                "description": "A phishing attachment technique.",
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": "T1566.001",
                    }
                ],
                "kill_chain_phases": [
                    {
                        "kill_chain_name": "mitre-attack",
                        "phase_name": "initial-access",
                    }
                ],
                "x_mitre_platforms": ["Windows"],
                "x_mitre_is_subtechnique": True,
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--003",
                "name": "Unrelated Reference",
                "description": "Not an ATT&CK technique reference.",
                "external_references": [
                    {
                        "source_name": "example",
                        "external_id": "T9999",
                    }
                ],
                "kill_chain_phases": [],
                "x_mitre_platforms": [],
            },
            {
                "type": "relationship",
                "id": "relationship--001",
                "relationship_type": "uses",
            },
        ]
    }

    data_directory = tmp_path / "data"
    data_directory.mkdir()

    data_file = data_directory / "enterprise-attack.json"

    data_file.write_text(
        json.dumps(dataset),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        mitre_loader,
        "DATA_DIRECTORY",
        data_directory,
    )

    monkeypatch.setattr(
        mitre_loader,
        "DATA_FILE",
        data_file,
    )

    return data_file


def test_load_attack_objects(sample_attack_dataset):
    objects = mitre_loader.load_attack_objects()

    assert len(objects) == 4


def test_load_attack_techniques_extracts_valid_records(
    sample_attack_dataset,
):
    techniques = mitre_loader.load_attack_techniques()

    assert len(techniques) == 2

    assert {
        item["technique_id"]
        for item in techniques
    } == {
        "T1110",
        "T1566.001",
    }


def test_brute_force_metadata_is_preserved(
    sample_attack_dataset,
):
    techniques = mitre_loader.load_attack_techniques()

    brute_force = next(
        item
        for item in techniques
        if item["technique_id"] == "T1110"
    )

    assert brute_force["technique_name"] == "Brute Force"
    assert brute_force["tactics"] == ["Credential Access"]
    assert brute_force["platforms"] == [
        "macOS",
        "Linux",
        "Windows",
    ]
    assert brute_force["is_subtechnique"] is False


def test_subtechnique_is_identified(sample_attack_dataset):
    techniques = mitre_loader.load_attack_techniques()

    subtechnique = next(
        item
        for item in techniques
        if item["technique_id"] == "T1566.001"
    )

    assert subtechnique["is_subtechnique"] is True


def test_technique_index_supports_direct_lookup(
    sample_attack_dataset,
):
    index = mitre_loader.build_technique_index()

    assert "T1110" in index
    assert index["T1110"]["technique_name"] == "Brute Force"


def test_missing_dataset_raises_error(tmp_path, monkeypatch):
    missing_file = tmp_path / "missing.json"

    monkeypatch.setattr(
        mitre_loader,
        "DATA_FILE",
        missing_file,
    )

    with pytest.raises(FileNotFoundError):
        mitre_loader.load_attack_objects()


def test_invalid_dataset_structure_raises_error(
    tmp_path,
    monkeypatch,
):
    data_file = tmp_path / "invalid.json"

    data_file.write_text(
        json.dumps({"unexpected": []}),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        mitre_loader,
        "DATA_FILE",
        data_file,
    )

    with pytest.raises(ValueError):
        mitre_loader.load_attack_objects()