#ifndef LAMA_DISASSEMBLER_H
#define LAMA_DISASSEMBLER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    const uint8_t *code;
    size_t code_size;
    size_t strings_size;
    size_t terminated_strings_size;
} LamaBytecode;

typedef enum {
    LAMA_FLOW_NEXT,
    LAMA_FLOW_JUMP,
    LAMA_FLOW_BRANCH,
    LAMA_FLOW_BEGIN,
    LAMA_FLOW_CBEGIN,
    LAMA_FLOW_CALL,
    LAMA_FLOW_CALL_CLOSURE,
    LAMA_FLOW_CLOSURE,
    LAMA_FLOW_RETURN,
    LAMA_FLOW_STOP
} LamaFlow;

typedef enum {
    LAMA_STACK_NORMAL,
    LAMA_STACK_UNKNOWN,
    LAMA_STACK_REFERENCE,
    LAMA_STACK_KEEP,
    LAMA_STACK_DUP,
    LAMA_STACK_SWAP,
    LAMA_STACK_STORE_INDIRECT,
    LAMA_STACK_STORE_ELEMENT
} LamaStackAction;

typedef struct {
    size_t size;
    int32_t target;
    LamaFlow flow;
    LamaStackAction action;
    uint32_t pops;
    uint32_t pushes;
    uint32_t scratch;
    int32_t scope;
    int32_t index;
    uint32_t arity;
    uint32_t locals;
    size_t locals_offset;
    uint32_t captures;
    size_t captures_offset;
    uint32_t capture_bounds[4];
} LamaInstructionInfo;

typedef enum {
    LAMA_DISASM_OK,
    LAMA_DISASM_TRUNCATED_INSTRUCTION,
    LAMA_DISASM_INVALID_OPCODE,
    LAMA_DISASM_STRING_OFFSET_OUT_OF_BOUNDS,
    LAMA_DISASM_UNTERMINATED_STRING,
    LAMA_DISASM_NEGATIVE_CAPTURE_COUNT,
    LAMA_DISASM_INVALID_CAPTURE_SCOPE,
    LAMA_DISASM_INCORRECT_OFFSET,
    LAMA_DISASM_NEGATIVE_OPERAND,
    LAMA_DISASM_WRITE_FAILED
} LamaDisasmStatus;

LamaDisasmStatus lama_disassemble_instruction(
    FILE *output,
    const LamaBytecode *bytecode,
    size_t offset,
    LamaInstructionInfo *info,
    size_t *written
);

LamaDisasmStatus lama_capture(
    const LamaBytecode *bytecode,
    size_t offset,
    int32_t *scope,
    int32_t *index
);

void lama_store_reference(uint8_t *code, size_t offset);

#endif
