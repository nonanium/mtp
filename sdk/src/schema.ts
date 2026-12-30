export interface MTPSchema<Input = unknown, Output = Input> {
  readonly _input: Input;
  readonly _output: Output;
  parseAsync(value: unknown): Promise<Output>;
}

export type MTPSchemaInput<Schema extends MTPSchema> = Schema["_input"];
export type MTPSchemaOutput<Schema extends MTPSchema> = Schema["_output"];
