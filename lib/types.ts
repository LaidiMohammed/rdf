export interface Step {
  order: number;
  title: string;
  body: string;
  tools: string[];
}

export interface Module {
  slug: string;
  title: string;
  subtitle: string;
  description: string;
  objective: string;
  context: string;
  steps: Step[];
  deliverables: string[];
  tools: string[];
  icon: string;
}
