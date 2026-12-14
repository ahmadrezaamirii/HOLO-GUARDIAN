rule HOLO_EICAR_Test_String {
    meta:
        description = "Detects the standard EICAR antivirus test string"
        safety = "test-only"
        score = "90"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule HOLO_Suspicious_Shell_Dropper {
    meta:
        description = "Heuristic indicator for shell download-and-execute text"
        score = "45"
    strings:
        $curl = /curl\s+[^\n]{0,300}\|\s*(sh|bash)/ nocase
        $wget = /wget\s+[^\n]{0,300}\|\s*(sh|bash)/ nocase
    condition:
        any of them
}
