/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package boundedread reads a file, or a bounded part of one, that someone other
// than the reader may have planted: a file in a tree the service user can write, read by a process
// that may run as root (`k3sm status`, the daemon's own crash-loop record). It
// opens without blocking, types and sizes the file on the one descriptor it
// reads, and refuses anything that is not a regular file within a byte bound,
// so a FIFO cannot hang the reader and a huge file cannot make it allocate
// without limit. It imports nothing from this module, so every package can use
// it without a cycle.
package boundedread
