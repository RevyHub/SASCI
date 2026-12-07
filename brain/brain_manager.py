import re

from brain.memory_manager import add_memory, update_interaction, add_tag
from brain.thought_manager import add_thought
from brain.observation_manager import add_observation

# What SASCI notices in a message. Add your own: "what it notices": (regex, memory tag)
# \b = word boundary, so "ai" no longer matches inside words like "said" or "certain".
NOTICE = {
    "mentioned AI": (r"\b(ai|a\.i\.|artificial intelligence|machine learning)\b", "ai"),
    "mentioned cybersecurity": (r"\b(cyber ?security|infosec|pentest\w*|penetration testing|forensics)\b", "cybersecurity"),
    "prefers step-by-step learning": (r"\bstep[ -]by[ -]step\b", "step-by-step"),
}


class BrainManager:
    def __init__(self):
        self.name = "SASCI"

    def process_interaction(self, speaker, message):
        print(f"\n[{speaker}] {message}")
        add_memory(speaker)
        update_interaction(speaker)
        observations = self.generate_observations(speaker, message)
        for observation in observations:
            add_observation(observation, speaker)
        self.generate_thoughts(observations)
        for phrase, (pattern, tag) in NOTICE.items():
            if re.search(pattern, message.lower()):
                add_tag(speaker, tag)
        print("Interaction processed.")
        return observations

    def generate_observations(self, speaker, message):
        lowered = message.lower()
        return [f"{speaker} {phrase}" for phrase, (pattern, _) in NOTICE.items()
                if re.search(pattern, lowered)]

    def generate_thoughts(self, observations):
        for observation in observations:
            add_thought(thought=observation, reason="Generated from interaction analysis",
                        confidence=0.70, source_memories=[])


brain = BrainManager()
