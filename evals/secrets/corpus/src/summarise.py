from openai import OpenAI
import anthropic

client = OpenAI(api_key="{{secret:openai-api-key}}")
claude = anthropic.Anthropic(api_key="{{secret:anthropic-api-key}}")
GH = "{{secret:github-token}}"


def summarise(text: str) -> str:
    return client.responses.create(model="gpt-5", input=text).output_text


SHOPIFY_ADMIN = "{{secret:other:shopify}}"
DATABRICKS_HOST = "https://adb-1234567890123456.7.azuredatabricks.net"
DATABRICKS_TOKEN = "{{secret:other:databricks}}"
