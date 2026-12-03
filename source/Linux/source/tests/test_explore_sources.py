"""Explore selection, scheduling and citation checks with local synthetic pages."""
from pathlib import Path
from unittest.mock import patch
import json
import sys
import threading
import time
import unittest

project = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(project / "release-files/runtime/app"))
from engine import ai, pipeline, providers
from engine.config import Config
from server import Jobs


def snapshot():
    return {"query":"orchards", "results":[
        {"id":f"S{i}", "title":f"Study {i}", "url":f"https://example.org/{i}",
         "snippet":"This discovery snippet must never stand in for a page."}
        for i in range(1,25)]}


def page(row, *_):
    text = f"Orchards in {row['id']} " + "harvest notes " * 450
    return {"document":{"blocks":[{"text":text}]}, "retrieved":"fixture", "content_sha256":"0"*64}


class ExploreTests(unittest.TestCase):
    def test_twenty_four_candidates_when_available(self):
        with (patch.object(providers,"wikipedia",return_value=snapshot()["results"]) as wiki,
              patch.object(providers,"duckduckgo",return_value=[])):
            response = providers.search("orchards", {"provider":"public"})
        self.assertEqual(wiki.call_args.args[1]["result_limit"],24)
        self.assertEqual([r["id"] for r in response["results"]],[f"S{i}" for i in range(1,25)])

    def test_automatic_stays_three_and_respects_a_lower_configured_limit(self):
        self.assertEqual(Config().max_sources,12)
        for limit, expected in [(12,3),(2,2)]:
            with (patch.object(pipeline,"execute_discover",return_value=snapshot()),
                  patch.object(pipeline,"read_result",side_effect=page) as read):
                result = pipeline.execute_search("orchards","answer",24,Config(max_sources=limit))
            self.assertEqual(read.call_count,expected)
            self.assertEqual(result["answer"]["citations"],[f"S{i}" for i in range(1,expected+1)])

    def test_twelve_keep_order_identity_text_budget_and_bounded_fanout(self):
        selected = [f"S{i}" for i in range(24,0,-2)]
        lock = threading.Lock()
        running = peak = 0
        def read(row,*args):
            nonlocal running,peak
            with lock:
                running += 1
                peak = max(peak,running)
            try:
                time.sleep(.01)
                return page(row)
            finally:
                with lock:
                    running -= 1
        original = snapshot()
        with patch.object(pipeline,"read_result",side_effect=read) as reads:
            result = pipeline.execute_answer(original,selected,Config())
        self.assertEqual(original,snapshot())
        self.assertEqual(sorted(c.args[0]["id"] for c in reads.call_args_list),sorted(selected))
        self.assertLessEqual(peak,4)
        self.assertEqual(Jobs(Config())._work_cost({"operation":"answer","source_ids":selected}),4)
        self.assertEqual(result["answer"]["citations"],selected)
        self.assertEqual(len(result["warnings"]),2)
        total = 0
        for sid,claim,evidence in zip(selected,result["answer"]["claims"],result["evidence"],strict=True):
            self.assertEqual(evidence["source_id"],sid)
            self.assertEqual(claim["source_ids"],[sid])
            self.assertTrue(claim["text"].startswith("Orchards in "+sid+" "))
            self.assertIn(claim["passage_ids"][0],{p["id"] for p in evidence["passages"]})
            total += len("\n\n".join(p["text"] for p in evidence["passages"]))
        self.assertLessEqual(total,16500)

    def test_invalid_selections_do_not_read(self):
        with patch.object(pipeline,"read_result") as read:
            for ids in ([],["S2","S2"],["S25"],[f"S{i}" for i in range(1,14)]):
                with self.assertRaises(ValueError):
                    pipeline.execute_answer(snapshot(),ids,Config())
            read.assert_not_called()

    def test_one_unreadable_document_never_substitutes_an_unselected_page_or_snippet(self):
        def partial(row,*args):
            if row["id"]=="S21":
                raise OSError("unavailable")
            return page(row)
        with patch.object(pipeline,"read_result",side_effect=partial):
            result = pipeline.execute_answer(snapshot(),["S24","S21","S15","S3"],Config())
        self.assertEqual(result["answer"]["citations"],["S24","S15","S3"])
        self.assertNotIn("discovery snippet",result["answer"]["text"])
        self.assertIn("S21"," ".join(result["warnings"]))

    def test_private_discovery_never_sends_evidence_without_permission(self):
        data = dict(snapshot(),connector_id="searxng:private")
        with (patch.object(pipeline,"read_result",side_effect=page),
              patch.object(ai,"synthesize") as model):
            result = pipeline.execute_answer(data,["S24","S22","S2","S3"],Config(ai_provider="ollama"))
            model.assert_not_called()
        self.assertEqual(result["answer"]["mode"],"extractive")
        self.assertEqual(len(result["answer"]["citations"]),4)

    def test_model_may_cite_twelve_matching_sources_but_must_link_every_passage(self):
        known = {f"S{i}.B1.C0":f"S{i}" for i in range(13,25)}
        claim = {"text":"Orchard records agree.", "source_ids":list(known.values()), "passage_ids":list(known)}
        def parse():
            return ai.parse_answer(json.dumps({"claims":[claim]}),set(known.values()),known)
        self.assertEqual(parse()["citations"],list(known.values()))
        claim["passage_ids"].pop()
        with self.assertRaises(ai.ModelError):
            parse()


if __name__ == "__main__":
    unittest.main()
