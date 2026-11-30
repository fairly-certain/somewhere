# 2026-11-30-2318-bootstrap-receiver

## Date

2026-11-30

## Slice

bootstrap-receiver

## Host

Linux amd64.

## Brief

Prevent new Firecracker bootstrap images from bundling a companion without the file receiver.

## Outcome

The image producer checks the staged Linux `sw-machined` binary before contacting Docker or downloading the certificate package. Artifact verification recognises both the runtime companion and historical CLI artifacts.

## Commit

`fix: require the runtime file receiver in bootstrap images (phase 2)`

## Not verified

Native image packing and boot qualification.
