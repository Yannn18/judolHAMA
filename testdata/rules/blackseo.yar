rule Judol_BlackSEO_Inject_1 {
    meta:
        description = "BlackSEO injection pattern"
        score = 95
    strings:
        $a = "judol" nocase
        $b = "injected" nocase
    condition:
        all of them
}

rule Judol_BlackSEO_Inject_2 {
    meta:
        description = "BlackSEO redirect pattern"
        score = 90
    strings:
        $a = "window.location" nocase
        $b = "redirect" nocase
    condition:
        all of them
}

rule Judol_Htaccess_Redirect {
    meta:
        description = "Htaccess redirect rule (server-side)"
        score = 70
    strings:
        $a = "RewriteRule" nocase
    condition:
        any of them
}