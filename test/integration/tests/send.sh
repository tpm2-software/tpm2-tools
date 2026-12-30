# SPDX-License-Identifier: BSD-3-Clause

source helpers.sh

# assume this script is run from the test/ directory
TPM2_COMMAND_FILE="${abs_srcdir}/test/integration/fixtures/get-capability-tpm-prop-fixed.bin"

start_up

if [ ! -f "${TPM2_COMMAND_FILE}" ]; then
    echo "No TPM2 command file, cannot run $0"
    exit 1
fi

# check default stdin(file fd)/stdout
tpm2 send < "${TPM2_COMMAND_FILE}" > /dev/null

# check default stdin(pipe fd) with output file
cat ${TPM2_COMMAND_FILE} | tpm2 send -o /dev/null

# check -o out and argument file input
tpm2 send -o /dev/null "${TPM2_COMMAND_FILE}"

# check a command without a body, TPM2_GetTestResult is just the 10 byte header
printf '\x80\x01\x00\x00\x00\x0a\x00\x00\x01\x7c' | tpm2 send -o /dev/null

# check that a truncated body is still an error
trap - ERR
head -c 11 "${TPM2_COMMAND_FILE}" | tpm2 send -o /dev/null
if [ $? -eq 0 ]; then
    echo "tpm2 send should have failed on a truncated command body"
    exit 1
fi
trap onerror ERR

exit 0
