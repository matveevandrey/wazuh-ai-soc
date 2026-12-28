"""Offline checks for the group boundary, disclosure and policy selection."""
import asyncio
import json
import tempfile
from pathlib import Path
import runpy
import unittest
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
gw = runpy.run_path(str(ROOT / "tools/install-telegram-gateway.py"))
policy = gw["access_settings"]


class Config(unittest.TestCase):
    def test_strict_settings(self):
        for raw in (None, {}, "all_members", {"mode": "all"}, {"mode":"admins","allow_users":[]},
                    {"mode":"admins", "log_denied":1}, {"mode":"admins","notify_denied":"false"}):
            with self.assertRaises(ValueError):
                policy(raw)
        for values in ("42", [0], [-4], [True], [3.0], ["45"]):
            with self.assertRaises(ValueError):
                policy(dict(mode="all_members",allowed_users=values))
        raw = json.loads((ROOT/"rootfs/etc/wazuh-ai/config.json").read_bytes())["telegram_access"]
        self.assertEqual(raw,policy({"mode":"all_members"}))

    def test_upgrade_explicit_and_repeat(self):
        choose = gw["configured_access"]
        self.assertEqual(choose({}, {})["mode"],"admins")
        old = {"allowed_users":[44,44,55]}
        self.assertEqual(choose({}, old),policy({"mode":"allowlist","allowed_users":[44,55]}))
        chosen = choose({}, old, "all_members")
        self.assertEqual(chosen,policy({"mode":"all_members","allowed_users":[44,55]}))
        configured = {"telegram_access": dict(chosen,log_denied=False,notify_denied=False)}
        self.assertEqual(choose(configured, old), configured["telegram_access"])
        self.assertEqual(choose({}, configured), configured["telegram_access"])
        with self.assertRaises(ValueError):
            choose({"telegram_access":None},old,"all_members")


class Access(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.sender = {"id":5, "first_name":"Demo\nUser", "last_name":"Example", "username":"demo"}
        self.message = {"message_id":7,"chat":{"type":"supergroup","id":-111},"from":self.sender,
                        "text":"@bot private-question"}
        self.model = AsyncMock(return_value="OK")
        self.mcp = AsyncMock(return_value=("только чтение",["read"],["read"]))
        self.admins = [{"user":{"id":8}}]
        async def respond(method, payload, **kw):
            if method == "getChatAdministrators":
                return self.admins
            return {"message_id":60}
        self.call = AsyncMock(side_effect=respond)

    async def send(self, mode="all_members", users=(), flags=None, **changes):
        self.call.reset_mock()
        self.model.reset_mock()
        access = policy(dict(mode=mode,allowed_users=list(users),**(flags or {})))
        await gw["handle"]({"message":dict(self.message,**changes)},self.call,-111,"Bot",self.mcp,
                           self.model,access)
        return self.call.await_args.args[1].get("text","") if self.call.await_count else ""

    async def test_member_question_reply_and_whoami(self):
        await self.send()
        self.model.assert_awaited_once_with("private-question","")
        await self.send(text="уточнение",reply_to_message={"from":{"id":gw["BOT_ID"]},"text":"контекст"})
        self.model.assert_awaited_once_with("уточнение","контекст")
        for text in ("/whoami@bot","/whoami"):
            reply = await self.send(text=text)
            self.assertIn("Telegram ID: 5",reply)
            self.assertIn("all_members",reply)
            self.assertIn("разрешён",reply)
            self.model.assert_not_awaited()
            self.assertEqual(self.call.await_count,1)
        self.mcp.assert_not_awaited()

    async def test_group_scope_for_commands_and_dialog(self):
        for changes in ({"chat":{"id":-222}}, {"chat":{"id":-111,"type":"private"}},
                        {"from":{"id":5,"is_bot":True}}, {"sender_chat":{"id":-111}},
                        {"from":{}}, {"from":{"id":True}}):
            for text in ("/whoami@bot","/status@bot","@bot question"):
                await self.send(text=text,**changes)
                self.model.assert_not_awaited()
                self.call.assert_not_awaited()
        for text in ("/whoami@other", "@other test", "question", "@bot2 question"):
            await self.send(text=text)
            self.call.assert_not_awaited()
        self.mcp.assert_not_awaited()

    async def test_modes(self):
        for mode,users,uid,allowed in (
            ("admins", [5],5,False), ("admins",[],8,True), ("allowlist",[],8,False),
            ("allowlist",[5],5,True), ("allowlist",[5],8,False),
            ("admins_and_allowlist",[5],8,True), ("admins_and_allowlist",[5],5,True),
            ("admins_and_allowlist",[8],5,False), ("all_members",[8],5,True)):
            with self.subTest(mode=mode,uid=uid):
                await self.send(mode,users,**{"from":{"id":uid}})
                self.assertEqual(self.model.await_count,int(allowed))
                if mode in ("allowlist","all_members") or (mode=="admins_and_allowlist" and uid in users):
                    self.assertNotIn("getChatAdministrators",[c.args[0] for c in self.call.await_args_list])

    async def test_denial_logging_and_switches(self):
        with self.assertLogs(gw["LOG"],level="INFO") as log:
            reply = await self.send("admins")
        self.assertIn("/whoami@Bot",reply)
        record = log.output[0]
        for part in ("user_id=5","DemoUser Example", "demo","not_authorized"):
            self.assertIn(part,record)
        self.assertNotIn("private-question",record)
        with self.assertNoLogs(gw["LOG"],level="INFO"):
            await self.send("allowlist",flags={"notify_denied":False,"log_denied":False})
            self.call.assert_not_awaited()
            reply = await self.send("allowlist",flags={"log_denied":False})
            self.assertIn("/whoami",reply)
        with self.assertLogs(gw["LOG"],level="INFO"):
            await self.send("allowlist",flags={"notify_denied":False})
            self.call.assert_not_awaited()
        self.model.assert_not_awaited()
        self.mcp.assert_not_awaited()

    async def test_commands_not_restricted_or_leaking_allowlist(self):
        for cmd in ("/help@bot","/whoami@bot","/status@bot","/ping@bot"):
            result = await self.send("allowlist",[987654],text=cmd)
            self.assertNotIn("987654",result)
            if "help" in cmd:
                self.assertIn("/whoami@Bot",result)
            if "whoami" in cmd:
                self.assertIn("закрыт",result)
            if "status" in cmd:
                self.assertIn("allowlist",result)
                self.assertIn("только чтение",result)
            self.model.assert_not_awaited()
        self.mcp.side_effect = TimeoutError()
        with self.assertLogs(gw["LOG"],level="WARNING"):
            self.assertIn("all_members",await self.send(text="/status@bot"))

    async def test_admin_lookup_failure(self):
        self.call.side_effect=[gw["TelegramError"](403),{},gw["TelegramError"](429),{}]
        with self.assertLogs(gw["LOG"],level="INFO") as log:
            self.assertIn("Не удалось проверить",await self.send("admins"))
        self.assertIn("check_failed",log.output[0])
        self.model.assert_not_awaited()
        self.assertIn("не удалось проверить",await self.send("admins",text="/whoami@bot"))


class Polling(unittest.IsolatedAsyncioTestCase):
    async def test_updates_are_isolated_and_commands_delivered(self):
        receive = gw["receive"]
        requests, sent = [], []
        def item(n, text):
            return {"update_id":n, "message":{"message_id":n, "chat":{"id":-111,"type":"group"},
                                            "from":{"id":111}, "text":text}}

        async def api(client, token, method, data=None, timeout=None):
            if method == "getMe":
                return {"id":gw["BOT_ID"],"username":"Bot","can_read_all_group_messages":True}
            if method == "getWebhookInfo":
                return {}
            if method == "getUpdates":
                requests.append(data["offset"])
                if len(requests) == 1:
                    return []
                if len(requests) == 2:
                    return [item(1,None),item(2,"/ping@Bot"), item(3,"/ping@Bot"),item(4,"/ping@Bot"),
                            item(5,"/status@Bot"),item(6,"\u200e\u2068/whoami@Bot\u2069")]
                raise asyncio.CancelledError
            self.assertEqual(method,"sendMessage")
            n = data["reply_parameters"]["message_id"]
            if n==2:
                raise RuntimeError("private message")
            if n==3:
                raise gw["TelegramError"](403)
            if n==4:
                raise asyncio.CancelledError
            sent.append(data["text"])
            return {"message_id":n+20}

        with tempfile.TemporaryDirectory() as d:
            config = json.loads((ROOT/"rootfs/etc/wazuh-ai/config.json").read_bytes())
            settings = {"token":str(gw["BOT_ID"])+":fixture", "chat_id":-111,
                        "dialog":{"limits":config["telegram_dialog"],"batch_mcp":config["batch_mcp"],
                                  "telegram_access":config["telegram_access"]}}
            Path(d,"telegram-commands.json").write_text(json.dumps(settings))
            Path(d,"telegram-dialog.txt").write_text("prompt")
            with patch.dict("os.environ", CREDENTIALS_DIRECTORY=d), patch.dict(
                    receive.__globals__, telegram=api,
                    list_mcp=AsyncMock(return_value=("read",["tool"],["tool"]))), \
                    self.assertLogs(gw["LOG"],level="INFO") as logs, self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(receive("https://example.test",None),timeout=4)
        self.assertEqual(requests,[0,0,7])
        self.assertEqual(len(sent),2)
        self.assertIn("all_members",sent[0])
        self.assertIn("Telegram ID: 111",sent[1])
        log = "\n".join(logs.output)
        self.assertNotIn("private message",log)
        for part in ("polling ok","update failed update_id=2","reply failed (403)","update cancelled",
                     "received cmd=status","delivered cmd=whoami"):
            self.assertIn(part,log)


if __name__ == "__main__":
    unittest.main()
