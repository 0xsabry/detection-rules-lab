rule Credential_Dumping_Tool_Strings
{
    meta:
        author = "Mohamed Sabry Hamdan"
        description = "Strings associated with LSASS credential dumping tools"
        mitre = "T1003.001"
    strings:
        $a = "sekurlsa::logonpasswords"
        $b = "privilege::debug"
        $c = "lsadump::sam"
    condition:
        2 of them
}
