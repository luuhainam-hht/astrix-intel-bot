from telethon.sync import TelegramClient
from telethon.sessions import StringSession
from getpass import getpass
with TelegramClient(StringSession(), int(input("API ID: ")), getpass("API hash: ")) as client:
    print("SECRET - paste only into Render environment:\n" + client.session.save())
