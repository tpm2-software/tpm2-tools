% tpm2_createloaded(1) tpm2-tools | General Commands Manual

# NAME

**tpm2_createloaded**(1) - Create and load a child object using the
TPM2_CreateLoaded command.

# SYNOPSIS

**tpm2_createloaded** [*OPTIONS*]

# DESCRIPTION

**tpm2_createloaded**(1) - Create a child object and load it into the TPM
with a single TPM2_CreateLoaded command. The object can either be a key or
a sealing object. A sealing object allows to seal user data to the TPM, with
a maximum size of 128 bytes.

TPM2_CreateLoaded was deprecated in version 184 of the TPM 2.0 Library
Specification and may not be supported by a given TPM; this tool fails if
the TPM does not support it. Most callers should use **tpm2_create**(1)
instead, which always uses TPM2_Create and additionally loads the created
object when **-c** is specified. This tool exists for callers that
specifically need the TPM2_CreateLoaded command itself.

Options that only exist on TPM2_Create, such as **\--creation-data**,
**\--creation-ticket**, **\--creation-hash**, **\--outside-info** and
**\--pcr-list**, are not available here; use **tpm2_create**(1) for those.

# OPTIONS

These options for creating the TPM entity:

  * **-C**, **\--parent-context**=_OBJECT_:

    The parent of the object to be created.

  * **-P**, **\--parent-auth**=_AUTH_:

    The authorization value of the parent object specified with **-C**.

  * **-p**, **\--key-auth**=_AUTH_:

    The authorization value for the created object.

  * **-g**, **\--hash-algorithm**=_ALGORITHM_:

    The hash algorithm for generating the objects name. This is optional
    and defaults to sha256 when not specified.

  * **-G**, **\--key-algorithm**=_ALGORITHM_:

    The key algorithm associated with this object. It defaults to "rsa" if not
    specified.

  * **-a**, **\--attributes**=_ATTRIBUTES_:

    The object attributes, optional. The default for created objects is:

    `TPMA_OBJECT_SIGN_ENCRYPT|TPMA_OBJECT_DECRYPT|TPMA_OBJECT_FIXEDTPM|
     TPMA_OBJECT_FIXEDPARENT|TPMA_OBJECT_SENSITIVEDATAORIGIN|
     TPMA_OBJECT_USERWITHAUTH`

    When **-i** is specified for sealing, `TPMA_OBJECT_SIGN_ENCRYPT` and
    `TPMA_OBJECT_DECRYPT` are removed from the default attribute set.
    The algorithm is set in a way where the object is only good for sealing
    and unsealing. I.e. one cannot use an object for sealing and cryptography
    operations.

    When **-L** is specified for adding policy based authorization information
    AND no string password is specified, the attribute
    `TPMA_OBJECT_USERWITHAUTH`
    is cleared unless an explicit choice is made by setting of the attribute
    with **-a** option. This prevents creation of objects with inadvertent auth
    model where in user intended to enforce a policy but inadvertently created
    an object with empty auth which can be used instead of policy authorization.

  * **-i**, **\--sealing-input**=_FILE_ or _STDIN_:

    The data file to be sealed, optional. If file is -, read from stdin.
    When sealing data only the _TPM\_ALG\_KEYEDHASH_ algorithm with a NULL
    scheme is allowed. Thus, **-G** cannot be specified.

  * **-L**, **\--policy**=_FILE_ or _HEX\_STRING_:

    The input policy file or a hex string, optional.

  * **-u**, **\--public**=_FILE_:

    The output file which contains the public portion of the created object,
    optional.

  * **-r**, **\--private**=_FILE_:

    The output file which contains the sensitive portion of the object,
    optional.
    [protection details](common/protection-details.md)

  * **-c**, **\--key-context**=_FILE_:

    The output file which contains the context of the loaded object. This
    option is required, except when only a cpHash is requested with
    **\--cphash** and no **\--rphash**.

  * **\--template-data**=_FILE_:

    An optional file output that saves the key template data (TPM2B_PUBLIC) to
    be used in **tpm2_policytemplate**.

  * **\--cphash**=_FILE_

    File path to record the hash of the command parameters. This is commonly
    termed as cpHash. NOTE: When this option is selected without
    **\--rphash**, the tool will not actually execute the command, it simply
    returns a cpHash.

* **\--rphash**=_FILE_

     File path to record the hash of the response parameters. This is commonly
     termed as rpHash.

  * **-S**, **\--session**=_FILE_:

    The session created using **tpm2_startauthsession**. Multiple of these can
    be specified. For example, you can have one session for auditing and another
    for encryption/decryption of the parameters.

[pubkey options](common/pubkey.md)

    Public key format.

  * **-o**, **\--output**=_FILE_:

    The output file path, recording the public portion of the object.

## References

[context object format](common/ctxobj.md) details the methods for specifying
_OBJECT_.

[authorization formatting](common/authorizations.md) details the methods for
specifying _AUTH_.

[algorithm specifiers](common/alg.md) details the options for specifying
cryptographic algorithms _ALGORITHM_.

[object attribute specifiers](common/obj-attrs.md) details the options for
specifying the object attributes _ATTRIBUTES_.

[common options](common/options.md) collection of common options that provide
information many users may expect.

[common tcti options](common/tcti.md) collection of options used to configure
the various known TCTI modules.

# EXAMPLES

## Setup

In order to create an object, we must first create a primary key as it's parent.
```bash
tpm2_createprimary -c primary.ctx
```

## Create and Load an EC Key Object

Verify that the TPM supports TPM2_CreateLoaded by checking that
tpm2\_getcap(1) commands returns TPM2\_CC\_CreateLoaded in the command set.
If it is not supported, use **tpm2_create**(1) with **-c** instead, which
creates and loads the object with TPM2_Create and TPM2_Load.

```bash
tpm2_createloaded -C primary.ctx -G ecc -u obj.pub -r obj.priv -c ecc.ctx
```

[returns](common/returns.md)

[footer](common/footer.md)
