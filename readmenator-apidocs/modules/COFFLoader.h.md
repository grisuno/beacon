# `COFFLoader.h`

> Source: [COFFLoader.h:1](../../COFFLoader.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`BofPinSections`](#bofpinsections), [`BofUnpinSections`](#bofunpinsections), [`BofFreeSectionsAndExitThread`](#boffreesectionsandexitthread)

## Functions

<a id="bofpinsections"></a>

### `BofPinSections`

`function` | [COFFLoader.h:26](../../COFFLoader.h#L26)

```c
uint32_t BofPinSections(void);
```

**Returns:** `uint32_t`

---

<a id="bofunpinsections"></a>

### `BofUnpinSections`

`function` | [COFFLoader.h:27](../../COFFLoader.h#L27)

```c
void BofUnpinSections(uint32_t id);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `id` | `uint32_t` |  |  |

---

<a id="boffreesectionsandexitthread"></a>

### `BofFreeSectionsAndExitThread`

`function` | [COFFLoader.h:28](../../COFFLoader.h#L28)

```c
void BofFreeSectionsAndExitThread(uint32_t id, uint32_t code);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `id` | `uint32_t` |  |  |
| `code` | `uint32_t` |  |  |

---
