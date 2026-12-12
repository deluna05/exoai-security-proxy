"""Legacy entry point for sequential core timing only. No concurrent HTTP load."""
from evaluate_metrics import AIGuardrail, dataset, latency

if __name__ == "__main__":
    print("Sequential sanitize_prompt only", latency(AIGuardrail(), dataset()))
