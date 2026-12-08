#!/bin/sh
# GIT_ASKPASS helper (SECURITY section 5.2): git calls it with its prompt as $1. The answers come
# from two variables of the git process set by the worker for one clone; nothing is read from or
# written to a file. No credential set: an empty answer, so git fails instead of prompting.
case "$1" in
    Username*) printf '%s\n' "${DSP_GIT_USERNAME:-}" ;;
    *) printf '%s\n' "${DSP_GIT_PASSWORD:-}" ;;
esac
