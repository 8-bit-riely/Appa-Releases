"""Try Appa's desktop query parser and result ranking on a fixed offline sample."""

import argparse

from source.Windows.runtime.app.engine.query import parse_query, refine_results


# These are fictional provider results. Appa filters and ranks them locally.
SAMPLE_RESULTS = [
    {
        "title": "A field guide to eclipses",
        "url": "https://observatory.example/field-guide.pdf",
        "ranking": {"score": 1.0},
    },
    {
        "title": "Timing an eclipse",
        "url": "https://observatory.example/timing.pdf",
        "ranking": {"score": 0.96},
    },
    {
        "title": "Classroom eclipse observations",
        "url": "https://museum.example/classroom.pdf",
        "ranking": {"score": 0.85},
    },
    {
        "title": "This week's sky",
        "url": "https://museum.example/weekly.html",
        "ranking": {"score": 0.75},
    },
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query", nargs="?", default="eclipse filetype:pdf lens:diverse")
    args = parser.parse_args()
    try:
        query = parse_query(args.query)
    except ValueError as error:
        parser.error(str(error))

    results, filtered = refine_results(SAMPLE_RESULTS, query)
    print(f"Query: {query.original}")
    print(f"{len(results)} of {len(SAMPLE_RESULTS)} sample results matched. Filtered: {filtered}.")
    for result in results:
        print(f"{result['id']}  {result['title']}")
        print(f"    {result['url']}")


if __name__ == "__main__":
    main()
