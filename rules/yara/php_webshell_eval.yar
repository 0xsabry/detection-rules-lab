rule PHP_Webshell_Eval_Base64
{
    meta:
        author = "Mohamed Sabry Hamdan"
        description = "PHP file evaluating base64-decoded request input"
        mitre = "T1505.003"
    strings:
        $eval = "eval("
        $b64 = "base64_decode("
        $input = "$_REQUEST"
    condition:
        all of them
}
