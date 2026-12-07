<?php
$k = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_RSA]);
$kp = sodium_crypto_box_keypair();
