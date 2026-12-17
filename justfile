# Development tasks for django-audit-log. Run `just` to list them.
#
# Tests run on SQLite in memory by default. `just test-pg` starts PostgreSQL in a podman
# (or docker) container, runs the suite against it and stops the container afterwards.

set positional-arguments := false

# Keep in step with pyproject.toml's classifiers and .github/workflows/pytest.yaml.
py_versions := "3.13 3.14"
django_versions := "5.2 6"
default_py := "3.13"
pg := "18"
engine := `command -v podman >/dev/null 2>&1 && echo podman || echo docker`

default:
    @just --list

# Install every dependency group into .venv
sync:
    uv sync --all-groups

# Run the tests on SQLite (extra args go to pytest)
test *args:
    uv run pytest {{ args }}

# Run the tests with a coverage report
coverage *args:
    uv run pytest --cov --cov-report=term-missing {{ args }}

# Run the tests on one Python and one Django series (5.2 or 6)
test-one py django *args:
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{ django }}" in
        5.2) spec="django>=5.2,<5.3" ;;
        6) spec="django>=6.0,<7" ;;
        *) echo "Django series must be 5.2 or 6, not {{ django }}" >&2; exit 1 ;;
    esac
    # Each Python keeps its own environment, so .venv stays on the default one
    export UV_PROJECT_ENVIRONMENT=".venvs/py{{ py }}"
    uv run -q --python {{ py }} --with "$spec" python -c 'import sys, django; print(f"=== Python {sys.version.split()[0]}, Django {django.get_version()}")'
    uv run -q --python {{ py }} --with "$spec" pytest -q {{ args }}

# Every supported Python with every supported Django series
test-matrix *args:
    #!/usr/bin/env bash
    set -euo pipefail
    for py in {{ py_versions }}; do
        for django in {{ django_versions }}; do
            just test-one "$py" "$django" {{ args }}
        done
    done

# Run the tests against PostgreSQL in a container named <name>, stopped afterwards
test-pg name="django-audit-log-pg" port="5499" *args:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z "$({{ engine }} ps -q --filter name="^{{ name }}$")" ]; then
        {{ engine }} rm -f "{{ name }}" >/dev/null 2>&1 || true
        {{ engine }} run -d --rm --name "{{ name }}" -p "127.0.0.1:{{ port }}:5432" \
            -e POSTGRES_HOST_AUTH_METHOD=trust "docker.io/library/postgres:{{ pg }}-alpine" >/dev/null
    fi
    trap '{{ engine }} stop "{{ name }}" >/dev/null 2>&1 || true' EXIT
    for _ in $(seq 60); do
        {{ engine }} exec "{{ name }}" pg_isready -U postgres -h 127.0.0.1 -q 2>/dev/null && break
        sleep 0.5
    done
    AUDIT_LOG_TEST_POSTGRES_PORT={{ port }} uv run pytest {{ args }}

# Lint with ruff
lint:
    uv run ruff check .

# Check formatting with ruff
format-check:
    uv run ruff format --check .

# Format and apply safe lint fixes
fix:
    uv run ruff check --fix .
    uv run ruff format .

# Type check with ty
typecheck:
    uv run ty check

# Write a migration after changing models.py
makemigrations *args:
    PYTHONPATH=. DJANGO_SETTINGS_MODULE=tests.settings uv run django-admin makemigrations django_audit_log {{ args }}

# Build the wheel and source archive, and check the archive holds only the package
build:
    #!/usr/bin/env bash
    set -euo pipefail
    rm -rf dist
    uv build -q
    unwanted="$(tar -tzf dist/*.tar.gz | grep -vE '/(src/django_audit_log/|README.md$|LICENSE$|CHANGELOG.md$|pyproject.toml$|PKG-INFO$|\.gitignore$)' || true)"
    [ -z "$unwanted" ] || { echo "Unexpected files in the source archive:" >&2; echo "$unwanted" >&2; exit 1; }
    if tar -tzf dist/*.tar.gz | grep -qE '\.sqlite3|__pycache__'; then echo "A database or cache is in the source archive" >&2; exit 1; fi
    echo "dist/ holds: $(ls dist | tr '\n' ' ')"

# Mutation testing: change the code in small ways and check that a test fails each time
mutate *args:
    uv run mutmut run {{ args }}

# Everything CI checks: lint, format, types, the test matrix and the package build
ci: lint format-check typecheck test-matrix build

# Remove caches and reports
clean:
    rm -rf dist mutants .pytest_cache htmlcov .coverage coverage.xml .ruff_cache .venvs
    find . -type d -name __pycache__ -prune -exec rm -r {} +
