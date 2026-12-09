# Pins the semgrep version the CI job runs. Dependabot's docker ecosystem reads
# image references from Dockerfiles, not from a `container:` line in a workflow,
# so the pin lives here. The job builds this image, which adds no layers, and runs
# the scan in it.
FROM semgrep/semgrep:1.187.0@sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062
