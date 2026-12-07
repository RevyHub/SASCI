from datetime import datetime

from brain import paths
from brain.storage import load_json, save_json
from brain.validator import load_blueprint, validate

MAX_OBSERVATIONS = 2000


def load_observations():
    return load_json(paths.OBSERVATION_FILE, [])


def save_observations(observations):
    save_json(paths.OBSERVATION_FILE, observations[-MAX_OBSERVATIONS:])


def add_observation(observation, source):
    new_observation = {
        "observation": observation,
        "source": source,
        "timestamp": datetime.now().isoformat(),
    }
    if not validate(new_observation, load_blueprint(paths.blueprint("observations"))):
        return False
    observations = load_observations()
    observations.append(new_observation)
    save_observations(observations)
    return True
