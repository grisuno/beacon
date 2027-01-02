# `render_template`

> Source: [render_template.py:1](../../render_template.py#L1) | language `py` | coverage 100.0% | [API index](../index.md)

Render a beacon C template with explicit environment values.

## Contents

- **Functions:** [`render`](#render), [`main`](#main)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_render_template_py__main(["main"])
    n_render_template_py__render(["render"])
    n_render_template_py__main --> n_render_template_py__render
```

## Functions

<a id="render"></a>

### `render`

`function` | [render_template.py:17](../../render_template.py#L17)

```python
def render(template: str, environ: dict[str, str]) -> str
```

Render one template, failing closed on unresolved variables.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `template` | `str` |  |  |
| `environ` | `dict[str, str]` |  |  |

**Returns:** `str`

*Called by:* [`main`](#main)

---

<a id="main"></a>

### `main`

`function` | [render_template.py:39](../../render_template.py#L39)

```python
def main(argv: list[str]) -> int
```

Render template path argv[1] to argv[2] using the process environment.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `argv` | `list[str]` |  |  |

**Returns:** `int`

*Calls:* [`render`](#render)

---
