"""Versioned descriptions of what the existing logon rules actually checked."""
from collections.abc import Mapping

VERSION = 1

CHECKED = {
    "shared_network_context": "Same source IP, destination host and logon type",
    "same_account": "Same normalized account name",
    "distinct_accounts": "Threshold of distinct normalized account names reached",
    "failure_threshold": "Failure count reached the threshold",
    "success_after_failure": "A success was processed after the recorded failures",
    "shared_ip_account": "Same source IP and normalized account name",
    "distinct_success_hosts": "Threshold of distinct host names with successful logons reached",
    "within_window": "Recorded event times fall within the configured window",
    "subject_session": "The credential-use record matches the observed source session",
    "same_nonzero_guid": "Credential use and destination logon carry the same nonzero GUID",
    "unique_use_candidate": "Exactly one eligible credential-use record carried that GUID",
    "destination_host_account": "Destination host and account match the credential-use record",
    "credential_use_before_logon": "Credential use precedes destination logon in the recorded times",
    "same_open_session": "Start and end match by host, logon ID, account and logon type",
}

NOT_CHECKED = {
    "clock_accuracy": "Accuracy or agreement of the source clocks",
    "log_coverage": "Completeness of the source logs",
    "account_identity": "Whether matching account names represent the same security principal",
    "ip_attribution": "Whether one source IP represents the same device or person",
    "authorization": "Whether the activity was authorized or malicious",
}

UNAVAILABLE = {
    "ntlm_time_missing": "NTLM event without a usable time",
    "ntlm_identity_missing": "NTLM event without workstation, account or validator",
    "logon_type_missing": "Logon event without a type",
    "network_logon_time_missing": "Network logon without a usable time",
    "network_identity_unavailable": "Network logon without a usable host, account or remote IP",
    "credential_use_host_or_time_missing": "Credential-use event without host or time",
    "credential_use_fields_unavailable": "Credential-use event without readable fields",
    "credential_use_session_id_unavailable": "Credential-use event without a usable source session ID",
    "credential_use_source_session_unavailable": "Credential-use event without a matching observed source session",
    "credential_use_link_fields_unavailable": "Credential-use event without usable host, account or GUID fields",
}

POLISH = {
    "Same source IP, destination host and logon type": "Ten sam adres IP źródła, host docelowy i typ logowania",
    "Same normalized account name": "Ta sama znormalizowana nazwa konta",
    "Threshold of distinct normalized account names reached": "Osiągnięto próg różnych znormalizowanych nazw kont",
    "Failure count reached the threshold": "Liczba odmów osiągnęła próg",
    "A success was processed after the recorded failures": "Sukces przetworzono po zapisanych odmowach",
    "Same source IP and normalized account name": "Ten sam adres IP źródła i ta sama znormalizowana nazwa konta",
    "Threshold of distinct host names with successful logons reached":
        "Osiągnięto próg różnych nazw hostów z udanym logowaniem",
    "Recorded event times fall within the configured window": "Zapisane czasy zdarzeń mieszczą się w ustawionym oknie",
    "The credential-use record matches the observed source session":
        "Rekord użycia poświadczeń pasuje do obserwowanej sesji źródłowej",
    "Credential use and destination logon carry the same nonzero GUID":
        "Użycie poświadczeń i logowanie docelowe mają ten sam niezerowy GUID",
    "Exactly one eligible credential-use record carried that GUID":
        "Dokładnie jeden kwalifikujący się rekord użycia poświadczeń zawierał ten GUID",
    "Destination host and account match the credential-use record":
        "Host docelowy i konto pasują do rekordu użycia poświadczeń",
    "Credential use precedes destination logon in the recorded times":
        "Zapisany czas użycia poświadczeń poprzedza zapisany czas logowania docelowego",
    "Start and end match by host, logon ID, account and logon type":
        "Początek i koniec pasują według hosta, identyfikatora sesji, konta i typu logowania",
    "Accuracy or agreement of the source clocks": "Dokładność i zgodność zegarów źródłowych",
    "Completeness of the source logs": "Kompletność dzienników źródłowych",
    "Whether matching account names represent the same security principal":
        "Czy zgodne nazwy kont oznaczają to samo konto w systemie",
    "Whether one source IP represents the same device or person":
        "Czy za tym samym IP stoi to samo urządzenie lub ta sama osoba",
    "Whether the activity was authorized or malicious": "Czy aktywność była autoryzowana lub złośliwa",
    "NTLM event without a usable time": "Zdarzenie NTLM bez użytecznego czasu",
    "NTLM event without workstation, account or validator": "Zdarzenie NTLM bez stacji, konta lub hosta weryfikującego",
    "Logon event without a type": "Zdarzenie bez typu logowania",
    "Network logon without a usable time": "Logowanie sieciowe bez użytecznego czasu",
    "Network logon without a usable host, account or remote IP":
        "Logowanie sieciowe bez użytecznego hosta, konta lub zdalnego IP",
    "Credential-use event without host or time": "Użycie poświadczeń bez hosta lub czasu",
    "Credential-use event without readable fields": "Użycie poświadczeń bez czytelnych pól",
    "Credential-use event without a usable source session ID":
        "Użycie poświadczeń bez użytecznego identyfikatora sesji źródłowej",
    "Credential-use event without a matching observed source session":
        "Użycie poświadczeń bez pasującej sesji źródłowej w dostępnych logach",
    "Credential-use event without usable host, account or GUID fields":
        "Użycie poświadczeń bez użytecznych pól hosta, konta lub GUID",
}

_RULES = {
    "multiple_hosts": ("shared_ip_account", "distinct_success_hosts", "within_window"),
    "possible_spray": ("shared_network_context", "distinct_accounts", "within_window"),
    "repeated_failures": ("shared_network_context", "same_account", "failure_threshold", "within_window"),
    "success_after_failures": ("shared_network_context", "same_account", "failure_threshold",
                               "success_after_failure", "within_window"),
    "possible_lateral_movement": ("subject_session", "same_nonzero_guid", "unique_use_candidate",
                                 "destination_host_account", "credential_use_before_logon", "within_window"),
    "logon_session": ("same_open_session",),
}


def finding_basis(rule: str) -> dict[str, object]:
    """Describe the checks of a result only when it is produced, not guessed on legacy rows."""
    limits = list(NOT_CHECKED)
    if rule == "logon_session":
        limits.remove("ip_attribution")
    return {"version": VERSION, "checked": list(_RULES[rule]), "not_checked": limits}


def basis_labels(data: object) -> tuple[list[str], list[str]] | None:
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != VERSION:
        return None

    def labels(key: str, table: Mapping[str, str]) -> list[str] | None:
        codes = data.get(key)
        if not isinstance(codes, list) or not codes or any(type(c) is not str or c not in table for c in codes):
            return None
        return [table[c] for c in dict.fromkeys(codes)]

    checked = labels("checked", CHECKED)
    limits = labels("not_checked", NOT_CHECKED)
    return (checked, limits) if checked and limits else None
