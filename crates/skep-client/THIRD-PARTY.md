# Third-party notice

The check for secrets of this crate, `src/leak_gate/kinds.rs`, holds a list of
forms by which the tokens of known services are told. 112 of them are taken
from [gitleaks](https://github.com/gitleaks/gitleaks), version 8.30.1 (tag
`v8.30.1`), the file `config/gitleaks.toml`.

They are not as gitleaks has them:

- 51 were changed where a value ends, so that one is found before a full stop,
  a comma or a bracket too, and its extent is known.
- 63, some of those 51 among them, were changed where a value begins, so that
  one is found right after a line break written as `\n`, and the value is told
  without it.
- One is written in two parts, so that the file holds no match of its own.

They are searched for with one thing added, as the list is made ready: where a
form asks for a word's edge behind its value, an `x` or a nought that is left of
a placeholder may stand before that edge.

gitleaks' floors of randomness are taken, form by form, but none lets a value by
alone: what lies under its floor is let by only where it is a plain filler, one
character over and over in each place that the service fills. How a filler of
each form is written is this project's own. gitleaks' key words were not taken.
Every other kind of secret on the list is this project's own.

gitleaks is distributed under the MIT license:

```text
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
