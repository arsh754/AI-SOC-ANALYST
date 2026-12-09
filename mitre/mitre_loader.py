import json
from pathlib import Path
from urllib.request import Request, urlopen


PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA_DIRECTORY = PROJECT_ROOT / "mitre" / "data"

ATTACK_DATA_URL = (
    "https://raw.githubusercontent.com/mitre-attack/"
    "attack-stix-data/master/enterprise-attack/enterprise-attack.json"
)

DATA_FILE = DATA_DIRECTORY / "enterprise-attack.json"


def download_attack_data(
    force_download: bool = False,
) -> Path:
    """
    Download the official MITRE Enterprise ATT&CK dataset.

    Reuse an existing local dataset unless a fresh download
    is explicitly requested.
    """

    DATA_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True,
    )

    if DATA_FILE.exists() and not force_download:
        return DATA_FILE

    request = Request(
        ATTACK_DATA_URL,
        headers={
            "User-Agent": "AI-SOC-Analyst/1.0",
        },
    )

    with urlopen(
        request,
        timeout=60,
    ) as response:
        data = response.read()

    try:
        dataset = json.loads(data)
    except json.JSONDecodeError as error:
        raise ValueError(
            "Downloaded ATT&CK data is not valid JSON."
        ) from error

    if not isinstance(dataset, dict):
        raise ValueError(
            "Invalid ATT&CK dataset: expected a JSON object."
        )

    if "objects" not in dataset:
        raise ValueError(
            "Invalid ATT&CK dataset: missing 'objects' collection."
        )

    if not isinstance(dataset["objects"], list):
        raise ValueError(
            "Invalid ATT&CK dataset: 'objects' must be a list."
        )

    temporary_file = DATA_FILE.with_suffix(".json.tmp")

    temporary_file.write_bytes(data)
    temporary_file.replace(DATA_FILE)

    return DATA_FILE


def load_attack_objects() -> list[dict]:
    """
    Load and validate the locally stored ATT&CK STIX objects.
    """

    if not DATA_FILE.exists():
        raise FileNotFoundError(
            "ATT&CK dataset not found. "
            "Run download_attack_data() first."
        )

    try:
        with DATA_FILE.open(
            "r",
            encoding="utf-8",
        ) as file:
            dataset = json.load(file)

    except json.JSONDecodeError as error:
        raise ValueError(
            "Invalid ATT&CK dataset: malformed JSON."
        ) from error

    if not isinstance(dataset, dict):
        raise ValueError(
            "Invalid ATT&CK dataset: expected a JSON object."
        )

    if "objects" not in dataset:
        raise ValueError(
            "Invalid ATT&CK dataset: missing 'objects' collection."
        )

    objects = dataset["objects"]

    if not isinstance(objects, list):
        raise ValueError(
            "Invalid ATT&CK dataset: 'objects' must be a list."
        )

    return objects


def load_attack_techniques() -> list[dict]:
    """
    Extract ATT&CK techniques and sub-techniques from STIX data.
    """

    objects = load_attack_objects()

    techniques = []

    for item in objects:
        if not isinstance(item, dict):
            continue

        if item.get("type") != "attack-pattern":
            continue

        external_references = item.get(
            "external_references",
            [],
        )

        if not isinstance(external_references, list):
            continue

        attack_reference = next(
            (
                reference
                for reference in external_references
                if isinstance(reference, dict)
                and reference.get("source_name") == "mitre-attack"
                and isinstance(
                    reference.get("external_id"),
                    str,
                )
                and reference["external_id"].startswith("T")
            ),
            None,
        )

        if attack_reference is None:
            continue

        tactics = []

        kill_chain_phases = item.get(
            "kill_chain_phases",
            [],
        )

        if isinstance(kill_chain_phases, list):
            for phase in kill_chain_phases:
                if not isinstance(phase, dict):
                    continue

                if (
                    phase.get("kill_chain_name")
                    == "mitre-attack"
                ):
                    tactics.append(
                        phase.get(
                            "phase_name",
                            "",
                        ).replace(
                            "-",
                            " ",
                        ).title()
                    )

        platforms = item.get(
            "x_mitre_platforms",
            [],
        )

        if not isinstance(platforms, list):
            platforms = []

        techniques.append(
            {
                "technique_id": attack_reference["external_id"],
                "technique_name": item.get("name", "Unknown"),
                "description": item.get("description", ""),
                "tactics": tactics,
                "platforms": platforms,
                "is_subtechnique": item.get(
                    "x_mitre_is_subtechnique",
                    False,
                ),
                "stix_id": item.get("id"),
            }
        )

    return techniques


def build_technique_index() -> dict[str, dict]:
    """
    Index ATT&CK techniques by their external technique ID.
    """

    techniques = load_attack_techniques()

    return {
        technique["technique_id"]: technique
        for technique in techniques
    }


if __name__ == "__main__":
    print("AI SOC Analyst — MITRE ATT&CK Loader")
    print("=" * 50)

    dataset_path = download_attack_data()

    techniques = load_attack_techniques()

    technique_index = build_technique_index()

    print(f"Dataset: {dataset_path}")
    print(f"Techniques loaded: {len(techniques)}")
    print(f"Indexed techniques: {len(technique_index)}")

    brute_force = technique_index.get("T1110")

    if brute_force:
        print("\nExample technique:")
        print(f"ID: {brute_force['technique_id']}")
        print(f"Name: {brute_force['technique_name']}")
        print(f"Tactics: {brute_force['tactics']}")
        print(f"Platforms: {brute_force['platforms']}")