"""AI usage sample for the AIBOM scan. Not meant to run."""
from langchain.chat_models import ChatOpenAI
from openai import OpenAI

client = OpenAI()
answer = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Hello"}],
)
vectors = client.embeddings.create(model="text-embedding-3-small", input="Hello")
chat = ChatOpenAI(model_name="gpt-3.5-turbo")
