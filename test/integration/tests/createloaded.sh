# SPDX-License-Identifier: BSD-3-Clause

source helpers.sh

cleanup() {
  rm -f key.pub key.priv key.ctx context.out

  if [ $(ina "$@" "no-shut-down") -ne 0 ]; then
    shut_down
  fi
}
trap cleanup EXIT

start_up

cleanup "no-shut-down"

# TPM2_CreateLoaded is deprecated and optional: skip if the TPM does
# not support it instead of silently falling back to Create+Load.
if ! tpm2 getcap commands | grep -i "TPM2_CC_CreateLoaded:" &> /dev/null; then
  echo "SKIP: TPM does not support TPM2_CC_CreateLoaded"
  skip_test
fi

tpm2 createprimary -Q -C o -g sha256 -G rsa -c context.out

tpm2 createloaded -Q -C context.out -G ecc -u key.pub -r key.priv -c key.ctx
tpm2 readpublic -Q -c key.ctx > /dev/null

# The loaded context is required when the command is dispatched.
if tpm2 createloaded -Q -C context.out -G ecc -u key.pub -r key.priv; then
  echo "ERROR: tpm2 createloaded without -c should fail"
  exit 1
fi

exit 0
