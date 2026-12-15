rule Ransom_Note_Generic
{
    meta:
        author = "Mohamed Sabry Hamdan"
        description = "Generic ransom note phrasing"
        mitre = "T1486"
    strings:
        $a = "your files have been encrypted"
        $b = "pay the ransom"
        $c = "decrypt your files"
    condition:
        any of them
}
