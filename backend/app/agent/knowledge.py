"""Small local MITRE ATT&CK knowledge base (Phase 3). Replaced by a vector store (RAG) later."""
MITRE = {
    "T1110": {"name": "Brute Force", "tactic": "Credential Access",
              "mitigations": ["Account lockout policy", "Multi-factor authentication", "Strong password policy"]},
    "T1110.001": {"name": "Brute Force: Password Guessing", "tactic": "Credential Access",
                  "mitigations": ["Account lockout policy", "Multi-factor authentication", "Block or rate-limit the source"]},
    "T1110.003": {"name": "Brute Force: Password Spraying", "tactic": "Credential Access",
                  "mitigations": ["Multi-factor authentication", "Ban common passwords", "Alert on one source trying many accounts"]},
    "T1136.001": {"name": "Create Account: Local Account", "tactic": "Persistence",
                  "mitigations": ["Audit account creation", "Restrict who can create accounts"]},
    "T1531": {"name": "Account Access Removal", "tactic": "Impact",
              "mitigations": ["Audit account deletion", "Restrict account management rights"]},
    "T1070.001": {"name": "Indicator Removal: Clear Windows Event Logs", "tactic": "Defense Evasion",
                  "mitigations": ["Forward logs to a central server", "Alert on event 1102", "Restrict log-clearing rights"]},
}
