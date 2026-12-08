<?php

function new_key()
{
    return openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
}

function sign_message($message, $key)
{
    openssl_sign($message, $signature, $key, OPENSSL_ALGO_SHA256);
    return $signature;
}

function legacy_checksum($data)
{
    return md5($data);
}
