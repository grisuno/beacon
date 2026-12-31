# Beacon generator templates

`beacon.c.in` and `stub.c.in` are the single source for the generated C
sources. `render_template.py` substitutes the shell variables the old
unquoted heredocs expanded, protecting escaped `\$` literals and supporting
`${VAR:-default}` fallbacks. `gen_beacon.sh` owns configuration, build,
UPX patching and staging only.
