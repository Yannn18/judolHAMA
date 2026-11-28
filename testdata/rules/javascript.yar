rule Judol_JS_Inject_1 {
    meta:
        description = "JavaScript injection for gambling"
        score = 90
    strings:
        $a = "document.write" nocase
        $b = "judol" nocase
    condition:
        all of them
}

rule Judol_JS_Inject_2 {
    meta:
        description = "JavaScript redirect to gambling site"
        score = 85
    strings:
        $a = "location.href" nocase
        $b = "casino" nocase
    condition:
        all of them
}