# Changelog

## 0.1.0 (2026-12-31)


### ⚠ BREAKING CHANGES

* meet contract 0.4.0 and fix the review findings

### Features

* add sign-in, token checks and permission checks ([a637055](https://github.com/centarisone/centarisone-rust/commit/a6370551f93d3d3d273518b0496157b93ca7beb5))
* meet contract 0.4.0 and fix the review findings ([a03507b](https://github.com/centarisone/centarisone-rust/commit/a03507be0fdc3d3aaaf0b18a56af4b4a55bda918))
* **web:** add ServiceClient and is_available ([2c1c16e](https://github.com/centarisone/centarisone-rust/commit/2c1c16ec36ab24eae02f79fa46f7d929935b6862))
* **web:** add ServiceClient for an application that signs nobody in ([af4f70c](https://github.com/centarisone/centarisone-rust/commit/af4f70c019fef1c22fbefbcf30d19f0840ade0cf))
* **web:** ask whether CentarisOne is available ([016871b](https://github.com/centarisone/centarisone-rust/commit/016871bb9dc25f4cb5bcabe235d933b2669641e5))


### Bug Fixes

* **auth:** say that nothing was sent when the connection is refused ([c83ddb1](https://github.com/centarisone/centarisone-rust/commit/c83ddb130bdf8a0f54ca044ab54d58cf20892891))
* **ci:** keep the checked crate out of the checkout and leave Cargo.lock to release-please ([be15346](https://github.com/centarisone/centarisone-rust/commit/be15346231446925b8635397e6d16d853e4b6b8a))
* keep a hanging key endpoint from costing workers or sign-ins ([571e1c3](https://github.com/centarisone/centarisone-rust/commit/571e1c345897fdfc5c697c33372c49cb3c8ebcd3))
* limit how long an unknown key ID holds a caller ([6b98755](https://github.com/centarisone/centarisone-rust/commit/6b98755e5aeadc25526acbb5e6fd8bf4a3a15149))
* **packaging:** publish only the sources of the library ([b10882f](https://github.com/centarisone/centarisone-rust/commit/b10882fbf8f29cf8f5056bec87932663b148109c))
* prepare the crate for the first release ([a493d17](https://github.com/centarisone/centarisone-rust/commit/a493d17f747268f10dbbc311091f111e0eab430b))
* tell a silent TLS handshake from a request that went out ([2dc645d](https://github.com/centarisone/centarisone-rust/commit/2dc645dac4445754cc7407f3f49f17a8de045b18))
* **web:** let one lost request answer only for its own callers ([9cf4200](https://github.com/centarisone/centarisone-rust/commit/9cf42002444ab28968f691c32027e5eb2ddaf291))
* **web:** share one request between callers of is_available ([d7717ed](https://github.com/centarisone/centarisone-rust/commit/d7717ed99b34645e83dc08eb52fbfe9b5cd9b0f8))
