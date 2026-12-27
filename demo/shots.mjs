/** The film, shot by shot. `start` and `at` run in the page, where stage.js and the app live. */
export const CASE = "apt29";
export const SHOTS = [
  {
    name: "the question",
    seconds: 5,
    quiet: true,
    start: () => (stage.cut(), stage.fade(0.9)),
    at: [
      [1.6, () => stage.point(stage.button("A company network"), 1.5)],
      [4.2, () => stage.hideHand()],
    ],
  },
  {
    name: "the scene",
    seconds: 7.2,
    start: () => (stage.cut(), stage.goTo("things happened", 0.6)),
  },
  {
    name: "the noise goes out",
    seconds: 6.4,
    start: () => (stage.cut(), stage.goTo("ordinary")),
  },
  {
    name: "follow the light",
    seconds: 9,
    speed: 1.3,
    start: () => (stage.cut(), stage.goTo("One program opens another")),
  },
  {
    name: "the jump",
    seconds: 5.6,
    speed: 1.15,
    start: () => (stage.cut(), stage.goTo("trail continues")),
  },
  {
    name: "the suspects",
    seconds: 5.6,
    start: () => (stage.cut(), stage.goTo("known groups work", 0.4)),
  },
  {
    name: "the doubt",
    seconds: 4.2,
    start: () => (stage.cut(), stage.goTo("None of them stands out")),
  },
  {
    name: "the proof",
    seconds: 5.4,
    start: () => (stage.cut(), stage.goTo("passwords Windows keeps in memory")),
  },
  {
    name: "the case file",
    seconds: 7.5,
    quiet: true,
    settle: 1.2,
    start: () => {
      stage.cut();
      stage.fade(0.5);
      story.setState({ playing: false });
      stage.button("Case file").click();
    },
    at: [[2.6, () => stage.scrollTo(document.querySelector(".file"), stage.heading("What to do"), 1.6)]],
  },
  {
    name: "the end",
    always: true,
    seconds: 6,
    quiet: true,
    start: () => {
      stage.cut();
      document.querySelector("main").style.visibility = "hidden";
      stage.title("CyberInvestigator", "From “was I hacked?” to a repaired system.<br>Every sentence with its proof.", 0.2);
      stage.fade(0, 0.8);
    },
  },
];
