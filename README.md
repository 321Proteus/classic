# classic

Classic is a Work-In-Progress IDA Pro plugin for extracting vtables and reconstructing C++ classes and objects.

## Requirements

- IDA 9.2 or higher, and the IDA SDK for your version:
    - **SDK 9.4 and newer** ships its own CMake layout, and Classic uses it.
    - **Older SDKs** need [`allthingsida/ida-cmake`](https://github.com/allthingsida/ida-cmake)
    cloned into the SDK root as `ida-cmake/`.
- CMake 3.25 or higher (3.27 with `ida-cmake`)
- A C++17 compiler
- Clang 21 or higher for clang-format

## Build

```sh
cmake -S . -B build -DIDASDK=/path/to/idasdk -DIDABIN=$HOME/.idapro
cmake --build build
```

On Windows, add `-A x64` to the configure step (Visual Studio generators).

The build goes to `$IDABIN/plugins/classic/`. Without `IDABIN` it is
`$IDASDK/bin/plugins/classic/`; copy that folder to your plugins directory.

## Run

Run **Classic** from *Edit > Plugins*. The settings are in *Options > Classes...*.

## License

[MIT](LICENSE)
