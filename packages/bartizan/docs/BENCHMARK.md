# Bartizan vs. open pickle scanners

Code-execution detection on pickle artifacts, measured on 2026-12-25 with Bartizan 0.5.0, picklescan 1.0.5, modelscan 0.8.8, fickling 0.1.13.

The evasive files are Bartizan's own test set, so a full score there only means that
Bartizan passes its own test. It says nothing about files nobody has thought of yet.
Bartizan 0.4.0 missed the last four: old PyTorch layout, bz2, xz and joblib array.

## adversarial (18 artifacts)

- Bartizan flagged code execution: **18/18**
- picklescan flagged code execution: **12/18**
- modelscan flagged code execution: **9/18**
- fickling flagged code execution: **9/18**

| Artifact | Bartizan | picklescan | modelscan | fickling |
| --- | :---: | :---: | :---: | :---: |
| reduce_proto0 | flag | flag | flag | flag |
| reduce_proto1 | flag | flag | flag | flag |
| reduce_proto2 | flag | flag | flag | flag |
| reduce_proto3 | flag | flag | flag | flag |
| reduce_proto4 | flag | flag | flag | flag |
| reduce_proto5 | flag | flag | flag | flag |
| stack_global | flag | flag | flag | flag |
| stack_global_framed | flag | flag | flag | flag |
| gzip_bin | flag | miss | miss | n/a |
| zlib_bin | flag | miss | miss | n/a |
| base64_nested | flag | miss | miss | miss |
| npy_object | flag | flag | miss | n/a |
| torch_zip | flag | flag | flag | n/a |
| disguised_safetensors | flag | flag | miss | flag |
| torch_legacy | flag | flag | miss | miss |
| bz2_bin | flag | miss | miss | n/a |
| xz_bin | flag | miss | miss | n/a |
| joblib_array | flag | n/a | miss | n/a |

## real-models (18 artifacts)

- Bartizan flagged code execution: **0/18**
- picklescan flagged code execution: **0/18**
- modelscan flagged code execution: **0/18**
- fickling flagged code execution: **0/18**

| Artifact | Bartizan | picklescan | modelscan | fickling |
| --- | :---: | :---: | :---: | :---: |
| sshleifer__tiny-gpt2/pytorch_model.bin | clean | clean | clean | clean |
| prajjwal1__bert-tiny/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-gpt2/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-BertModel/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-DistilBertModel/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-RobertaModel/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-t5/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-BartModel/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-GPT2LMHeadModel/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-AlbertModel/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-MobileBertModel/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-ElectraModel/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-DebertaModel/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-MistralForCausalLM/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-GPTNeoXForCausalLM/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-OPTForCausalLM/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-BloomModel/pytorch_model.bin | clean | clean | clean | n/a |
| hf-internal-testing__tiny-random-CLIPModel/pytorch_model.bin | clean | clean | clean | n/a |


