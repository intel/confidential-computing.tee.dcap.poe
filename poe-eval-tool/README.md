# Intel® Platform Ownership Endorsement Evaluator (Intel® POE Evaluator Tool)

> NOTE: This is a placeholder README and will be expanded.

`poe-eval-tool` evaluates a signed Platform Ownership Endorsement (POE) and
identifies the endorsed platform owner.

## Build

For build instructions, see the top-level project documentation.

## Usage

```
poe-eval-tool --help
```

## Configuration

The tool reads an optional configuration file, selected with `--config FILE`.
A template, `poe-eval-tool.cfg.sample`, is shipped next to the executable — copy
it to `poe-eval-tool.cfg`, edit it, and pass it with `--config`.

## License

See `License.txt`.
