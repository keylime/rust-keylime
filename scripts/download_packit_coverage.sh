#!/bin/bash

# There are 3 options how to tell this script where to start
# --artifacts-url - Testing Farm artifacts URL, provided by testing-farm script
# --testing-farm-log - Log of 'testing-farm request' command from where artifacts URL will be parsed
# --github-sha - PR merge commit provided by GitHub, here we will try to get artifacts URL using GitHub API

if [ "$1" == "--artifacts-url" -a -n "$2" ]; then
    TF_ARTIFACTS_URL="$2"
elif [ "$1" == "--testing-farm-log" -a -n "$2" ]; then
    TT_LOG="$2"
elif [ "$1" == "--github-sha" -a -n "$2" ]; then
    GITHUB_SHA="$2"
elif [ -n "$GITHUB_SHA" ]; then
    :
else
    echo "Neither --github-sha nor --artifacts-url nor --testing-farm-log arguments were provided"
    exit 1
fi

##############################################
# initial configuration, adjust when necessary
##############################################

# maximum duration of the task in seconds
MAX_DURATION="${MAX_DURATION:-5400}"  # 90 minutes

# absolute deadline shared by all the GitHub API polling loops, computed
# once so that elapsed time cannot be reset or lost, e.g. when the API
# calls run in command substitutions
DEADLINE=$(( $(date +%s) + ${MAX_DURATION} ))

# delay in seconds before doing another URL read
# should not be too short not to exceed GitHub API quota
SLEEP_DELAY="${SLEEP_DELAY:-120}"

# github user/project we are going to work with
PROJECT="keylime/rust-keylime"

# TF_JOB_PATTERN is a regular expression matching Testing Farm jobs that do code
# coverage measurement and upload coverage XML files to a web drive
# currently we are doing that in jobs running tests on Fedora, whatever is the
# version currently used by the CI, so do not pin the Fedora release here
TF_JOB_PATTERN="${TF_JOB_PATTERN:-testing-farm:fedora-[0-9]+-x86_64}"
TF_ARTIFACTS_URL_PREFIX="https://artifacts.dev.testing-farm.io"
TF_COVERAGE_DATA_DIR="/setup/generate_upstream_rust_keylime_code_coverage.*/data"

# jq code extracting artifacts URLs of all completed Testing Farm jobs
# matching TF_JOB_PATTERN from a GitHub API check-runs response
JQ_COMPLETED_URLS="[.check_runs[]? | select(.name | test(\"${TF_JOB_PATTERN}\")) | select(.status == \"completed\") | .output.summary | select(. != null) | match(\"${TF_ARTIFACTS_URL_PREFIX}[^ ]*\") | .string] | join(\" \")"

# jq code counting the Testing Farm jobs matching TF_JOB_PATTERN that have
# not completed yet, produces no output when check runs cannot be read
JQ_PENDING_JOBS="if (.check_runs) then ([.check_runs[] | select(.name | test(\"${TF_JOB_PATTERN}\")) | select(.status != \"completed\")] | length) else empty end"

GITHUB_API_PREFIX_URL="https://api.github.com/repos/${PROJECT}"

##################################
# no need to change anything below
##################################

# build GITHUB_API_URLs
GITHUB_API_COMMIT_URL="${GITHUB_API_PREFIX_URL}/commits"

TMPFILE=$( mktemp )

# run API call and parse the required value
# repeat until we get the value or reach the task deadline
# URL - API URL
# JQ_REF - code for jq that will be used for JSON parsing
# ERROR_MSG - error message to print in case we fail to parse the value
# EXP_VALUE - expected value (used e.g. when waiting for job completion)
function do_GitHub_API_call() {
    local URL="$1"
    local JQ_REF="$2"
    local ERROR_MSG="$3"
    local EXP_VALUE="$4"
    local VALUE=''

    while [ -z "${VALUE}" -o \( -n "${EXP_VALUE}" -a "${VALUE}" != "${EXP_VALUE}" \) ] && [ "$(date +%s)" -lt "${DEADLINE}" ]; do
        if [ "$URL" != "-" ]; then  # when URL='-', we reuse data downloaded previously
            curl --retry 5 -s -H "Accept: application/vnd.github.v3+json" "$URL" &> ${TMPFILE}
        fi
        VALUE=$( cat ${TMPFILE} | jq "${JQ_REF}" | sed 's/"//g' )
        if [ -z "${VALUE}" ] || [ -n "${EXP_VALUE}" -a "${VALUE}" != "${EXP_VALUE}" ]; then
            if [ -z "${ERROR_MSG}" ]; then
                echo "Warning: Failed to read data using GitHub API, trying again after ${SLEEP_DELAY} seconds" 1>&2
            else
                echo "$ERROR_MSG" 1>&2
            fi
            sleep ${SLEEP_DELAY}
        fi
    done

    # the loop above ends either when the value is read or when the shared
    # deadline is reached, fail when the expected value was not read in time
    if [ -z "${VALUE}" ] || [ -n "${EXP_VALUE}" -a "${VALUE}" != "${EXP_VALUE}" ]; then
         echo "Error: Maximum job duration exceeded. Terminating" 1>&2
         exit 9
    fi

    echo $VALUE
}


# download coverage reports from the given Testing Farm artifacts URLs,
# sets DOWNLOADED to True when a coverage report was downloaded successfully;
# a nonempty COVERAGE_DIR is only provisional, the candidate is selected
# after a report downloads successfully, otherwise the next candidate is tried
function download_coverage() {
    DOWNLOADED="False"
    COVERAGE_DIR=''
    for TF_ARTIFACTS_URL in $1; do
        echo "TF_ARTIFACTS_URL=${TF_ARTIFACTS_URL}"
        COVERAGE_DIR=$( curl --retry 5 ${TF_ARTIFACTS_URL}/results.xml | grep -E -m 1 -o "${TF_ARTIFACTS_URL}.*${TF_COVERAGE_DATA_DIR}" )
        if [ -z "${COVERAGE_DIR}" ]; then
            echo "No coverage data found in ${TF_ARTIFACTS_URL}, trying next job..."
            continue
        fi
        echo "COVERAGE_DIR=${COVERAGE_DIR}"
        for REPORT in e2e_coverage.txt.tar.gz upstream_coverage.xml.tar.gz; do
            # download test coverage
            COVERAGE_URL=${COVERAGE_DIR}/${REPORT}
            echo "Trying to download \"${COVERAGE_URL}\""
            # download the file
            if curl --fail-with-body --retry 5 -L -o "${REPORT}" "${COVERAGE_URL}"; then
                echo "Successfully downloaded \"${COVERAGE_URL}\""
                DOWNLOADED="True"
                tar -xvf ${REPORT}
            else
                echo "Failed to download \"${COVERAGE_URL}\""
                rm -f ${REPORT}
            fi
        done
        # select the candidate only after a report downloaded successfully
        if [ "${DOWNLOADED}" == "True" ]; then
            break
        fi
        echo "Could not download coverage reports from ${TF_ARTIFACTS_URL}, trying next job..."
    done
}


# if the GitHub Action has been triggered by a PR,
# we need to find Testing farm test results through GitHub API
if [ -n "${GITHUB_SHA}" -a -z "${TF_ARTIFACTS_URL}" -a -z "${TT_LOG}" ]; then

    echo "Trying to find Testing Farm / Packit CI test results using GitHub API"

    echo "Fist I need to find the respective PR commit"
    GITHUB_API_SHA_URL="${GITHUB_API_COMMIT_URL}/${GITHUB_SHA}"

    # Now we try to parse URL of Testing farm job from GITHUB_API_RUNS_URL page
    GITHUB_PR_SHA=$( do_GitHub_API_call "${GITHUB_API_SHA_URL}" \
                                     ".parents[1].sha" \
                                     "Failed to parse PR commit from ${GITHUB_API_RUNS_URL}, trying again after ${SLEEP_DELAY} seconds..." ) || exit 9
    echo "GITHUB_PR_SHA=${GITHUB_PR_SHA}"

    echo "Now we read check-runs details"
    # build GITHUB_API_RUNS_URL using the COMMIT
    GITHUB_API_RUNS_URL="${GITHUB_API_COMMIT_URL}/${GITHUB_PR_SHA}/check-runs?per_page=100"
    echo "GITHUB_API_RUNS_URL=${GITHUB_API_RUNS_URL}"

    # Now we wait for a first Testing Farm job matching TF_JOB_PATTERN to
    # complete and parse the artifacts URLs of all such completed jobs,
    # further polling continues in the download section below
    TF_ARTIFACTS_URLS=$( do_GitHub_API_call "${GITHUB_API_RUNS_URL}" \
                                     "${JQ_COMPLETED_URLS}" \
                                     "Waiting for a Testing Farm job (${TF_JOB_PATTERN}) to complete, trying again after ${SLEEP_DELAY} seconds..." ) || exit 9
    echo "TF_ARTIFACTS_URLS=${TF_ARTIFACTS_URLS}"

fi

# if we were provided with testing-farm command log
# we will parse artifacts from the log
if [ -n "${TT_LOG}" ]; then
    cat ${TT_LOG}
    TF_ARTIFACTS_URL=$( grep -E -o "${TF_ARTIFACTS_URL_PREFIX}[^ ]*" ${TT_LOG} )
fi

# now we have the artifacts URL(s) so we can proceed with the download
# when multiple Testing Farm jobs were found (e.g. several Fedora releases),
# try each of them until we find one providing coverage data
if [ -z "${TF_ARTIFACTS_URLS}" ]; then
    TF_ARTIFACTS_URLS="${TF_ARTIFACTS_URL}"
fi

download_coverage "${TF_ARTIFACTS_URLS}"

# when the Testing Farm jobs were discovered using GitHub API, keep polling
# while any matching job is still in progress and no coverage report has
# been downloaded yet, stop once all matching jobs completed without
# providing coverage data
while [ "${DOWNLOADED}" != "True" ] && [ -n "${GITHUB_API_RUNS_URL}" ]; do

    # count the matching Testing Farm jobs that have not completed yet
    PENDING_JOBS=$( do_GitHub_API_call "${GITHUB_API_RUNS_URL}" \
                                    "${JQ_PENDING_JOBS}" \
                                    "Failed to read Testing Farm job (${TF_JOB_PATTERN}) states from ${GITHUB_API_RUNS_URL}, trying again after ${SLEEP_DELAY} seconds..." ) || exit 9

    # refresh the candidate list, jobs completed in the meantime are
    # included as this query runs after the pending jobs count above
    TF_ARTIFACTS_URLS=$( do_GitHub_API_call "${GITHUB_API_RUNS_URL}" \
                                     "${JQ_COMPLETED_URLS}" \
                                     "Failed to parse Testing Farm job (${TF_JOB_PATTERN}) URL from ${GITHUB_API_RUNS_URL}, trying again after ${SLEEP_DELAY} seconds..." ) || exit 9
    download_coverage "${TF_ARTIFACTS_URLS}"

    # stop polling when a coverage report was downloaded or when all
    # matching jobs completed without providing coverage data
    if [ "${DOWNLOADED}" == "True" ] || [ "${PENDING_JOBS}" -eq 0 ]; then
        break
    fi

    echo "Testing Farm jobs (${TF_JOB_PATTERN}) still in progress, trying again after ${SLEEP_DELAY} seconds..."
    sleep ${SLEEP_DELAY}
    if [ "$(date +%s)" -ge "${DEADLINE}" ]; then
         echo "Error: Maximum job duration exceeded. Terminating" 1>&2
         exit 9
    fi

done

# Fail in case no file was downloaded
if [[ "${DOWNLOADED}" != "True" ]]; then
  echo "Could not download any coverage report"
  exit 5
fi
