rule Judol_1 {
    meta:
        description = "Gambling keyword: judi online"
        score = 90
    strings:
        $a = "judi online" nocase
        $b = "slot online" nocase
    condition:
        any of them
}

rule Judol_2 {
    meta:
        description = "Gambling keyword: casino"
        score = 85
    strings:
        $a = "casino" nocase
        $b = "kasino" nocase
    condition:
        any of them
}

rule Judol_3 {
    meta:
        description = "Gambling keyword: togel"
        score = 80
    strings:
        $a = "togel" nocase
        $b = "toto gelap" nocase
    condition:
        any of them
}