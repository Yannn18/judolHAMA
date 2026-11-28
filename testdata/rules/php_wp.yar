rule Judol_PHP_Backdoor_1 {
    meta:
        description = "PHP backdoor pattern"
        score = 95
    strings:
        $a = "eval(" nocase
        $b = "base64_decode" nocase
    condition:
        all of them
}

rule Judol_WP_Inject_1 {
    meta:
        description = "WordPress injection pattern"
        score = 90
    strings:
        $a = "wp_" nocase
        $b = "injected" nocase
    condition:
        all of them
}