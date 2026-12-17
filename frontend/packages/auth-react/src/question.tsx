import type { SignupQuestion } from "@ankh/types";
import { Field, FieldDescription, FieldLabel } from "@ankh/ui";

export function answerError(question: SignupQuestion | null, value: string) {
  if (!question) return null;
  const answer = value.trim();
  if (!answer && question.required) return "Please answer the signup question.";
  if (Array.from(answer).length > question.limit)
    return `Keep the note to ${question.limit} characters`;
  return null;
}

export function SignupQuestionField({
  question,
  value,
  onChange,
}: {
  question: SignupQuestion;
  value: string;
  onChange: (answer: string) => void;
}) {
  return (
    <Field>
      <FieldLabel htmlFor="signup-note">{question.prompt}</FieldLabel>
      <textarea
        className="ankh-input"
        id="signup-note"
        rows={3}
        required={question.required}
        aria-describedby="signup-help"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      <FieldDescription id="signup-help">
        {question.required ? "Required." : "Optional."} {question.help}{" "}
        {Array.from(value.trim()).length} / {question.limit} characters
      </FieldDescription>
    </Field>
  );
}
