// 画面の描画とアニメーション制御エンジン
// 各コンテンツ（プロトコルや業務フロー）の中身は外部データとして定義する
'use strict';

(() => {
  // 既存データファイル（window.PV）との互換性を維持
  const AppData = window.PV;

  /* ---------- 汎用ヘルパー関数 ---------- */
  const querySelector = (selector, parent = document) => parent.querySelector(selector);
  const SVG_NS = 'http://www.w3.org/2000/svg';

  // XSS対策用のHTMLエスケープ
  const escapeHtml = (str) =>
    String(str ?? '').replace(/[&<>"]/g, (char) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
    }[char]));

  // SVG要素の生成ヘルパー
  const createSvgElement = (tagName, attributes = {}, textContent) => {
    const element = document.createElementNS(SVG_NS, tagName);
    for (const [key, value] of Object.entries(attributes)) {
      if (value !== undefined) element.setAttribute(key, value);
    }
    if (textContent !== undefined) element.textContent = textContent;
    return element;
  };

  // 空行(\n\n)で段落(<p>)分け、単一の改行(\n)を<br>に変換
  const formatParagraphs = (text) =>
    String(text || '')
      .split('\n\n')
      .filter(Boolean)
      .map((paragraph) => `<p>${escapeHtml(paragraph).replace(/\n/g, '<br>')}</p>`)
      .join('');

  const ensureArray = (value) => (Array.isArray(value) ? value : [value]);
  const CIRCLED_NUMBERS = '①②③④⑤⑥⑦⑧⑨⑩⑪⑫⑬⑭⑮⑯⑰⑱⑲⑳';

  /* ---------- アプリケーション状態管理 ---------- */
  const appState = {
    currentTopic: null, // 現在選択されているプロトコル/テーマオブジェクト
    currentStep: -1,    // 現在のステップ番号（-1は初期概要表示）
    selectedEvent: null,// インスペクターで詳細表示中のイベント（パケット）
    playbackSpeed: 1,   // アニメーション再生速度倍率（0.5 / 1 / 2）
    activeAnimation: null, // 実行中のアニメーションキャンセル用トークン
    isAutoPlaying: false,  // 通し再生モード中かどうか
  };

  /* ---------- ルーティング制御 ---------- */
  // ※SharePointのiframeサンドボックスへ移植する際は、ここをメモリ管理またはinvoke連携に差し替え可能
  function parseUrlHash() {
    const [topicId, stepStr] = location.hash.replace(/^#\/?/, '').split('/');
    const topic = AppData.protocols.find((item) => item.id === topicId) || AppData.protocols[0];
    const step =
      stepStr === undefined
        ? -1
        : Math.max(-1, Math.min(Number(stepStr), topic.steps.length));
    return { topic, step };
  }

  function navigateToStep(topicId, stepIndex, shouldPushHistory = true) {
    const nextHash = `#/${topicId}` + (stepIndex >= 0 ? `/${stepIndex}` : '');
    if (location.hash !== nextHash) {
      const historyMethod = shouldPushHistory ? history.pushState : history.replaceState;
      historyMethod.call(history, null, '', nextHash);
    }
    renderAll();
  }

  window.addEventListener('popstate', renderAll);

  /* ---------- 左サイドバー（ナビゲーション）描画 ---------- */
  function renderNavigation() {
    const navElement = querySelector('#nav');
    navElement.innerHTML = '';

    // グループごとにトピックを分類
    const groupedTopics = {};
    for (const topic of AppData.protocols) {
      (groupedTopics[topic.group] ||= []).push(topic);
    }

    for (const [groupName, topicList] of Object.entries(groupedTopics)) {
      navElement.insertAdjacentHTML('beforeend', `<div class="nav-group">${escapeHtml(groupName)}</div>`);

      for (const topic of topicList) {
        const link = document.createElement('a');
        link.href = `#/${topic.id}`;
        link.className = 'nav-item' + (topic === appState.currentTopic ? ' active' : '');
        link.innerHTML = `<span class="nav-name">${escapeHtml(topic.name)}</span><span class="nav-title">${escapeHtml(topic.title)}</span>`;
        link.onclick = (event) => {
          event.preventDefault();
          stopAutoPlay();
          navigateToStep(topic.id, -1);
          document.body.classList.remove('nav-open');
        };
        navElement.appendChild(link);
      }
    }
  }

  /* ---------- 経路探索（ノード間の最短経路を幅優先探索で算出） ---------- */
  function findShortestPath(topic, startNodeId, endNodeId) {
    if (startNodeId === endNodeId) return [startNodeId];

    // 無向グラフの隣接リストを構築
    const adjacencyList = {};
    for (const [nodeA, nodeB] of topic.links) {
      (adjacencyList[nodeA] ||= []).push(nodeB);
      (adjacencyList[nodeB] ||= []).push(nodeA);
    }

    const previousNode = { [startNodeId]: null };
    const queue = [startNodeId];

    while (queue.length > 0) {
      const currentNode = queue.shift();
      if (currentNode === endNodeId) break;

      for (const neighbor of adjacencyList[currentNode] || []) {
        if (!(neighbor in previousNode)) {
          previousNode[neighbor] = currentNode;
          queue.push(neighbor);
        }
      }
    }

    // 経路が見つからない場合は直線で結ぶ
    if (!(endNodeId in previousNode)) return [startNodeId, endNodeId];

    const path = [];
    for (let node = endNodeId; node !== null; node = previousNode[node]) {
      path.unshift(node);
    }
    return path;
  }

  /* ---------- ノード状態の累積計算（指定ステップまでの状態変化をマージ） ---------- */
  function getAccumulatedNodeStates(topic, uptoStepIndex) {
    const accumulatedStates = {};
    topic.steps.slice(0, uptoStepIndex + 1).forEach((step) => {
      Object.assign(accumulatedStates, step.state || {});
    });
    return accumulatedStates;
  }

  /* ---------- トポロジー図（構成図）のSVG描画 ---------- */
  const NODE_ICONS = {
    pc: 'M-13 -9h26v15h-26z M-17 9h34',
    server: 'M-11 -13h22v8h-22z M-11 -3h22v8h-22z M-11 7h22v6h-22z',
    router: 'M-12 0h24 M0 -12v24 M-12 0l5 -4 M-12 0l5 4 M12 0l-5 -4 M12 0l-5 4',
    cloud: 'M-14 6a7 7 0 0 1 2 -13a9 9 0 0 1 17 2a6 6 0 0 1 -1 11z',
    key: 'M-4 -4a7 7 0 1 1 0.1 0 M2 2l11 11 M8 8l-3 3 M11 11l-3 3',
    nat: 'M-12 -6h24 M8 -10l4 4l-4 4 M12 6h-24 M-8 2l-4 4l4 4',
    relay: 'M-12 0h24 M-4 -8l8 8l-8 8',
    attacker: 'M-10 6a10 10 0 0 1 20 0z M-6 -6a6 6 0 1 0 12 0a6 6 0 1 0 -12 0',
    user: 'M0 -11a5 5 0 1 1 0 10a5 5 0 1 1 0 -10z M-11 12c0 -6 5 -9 11 -9s11 3 11 9',
    document: 'M-10 -13h14l6 6v20h-20z M4 -13v6h6 M-5 -1h10 M-5 4h10 M-5 9h6',
    building: 'M-11 13v-26h22v26z M-15 13h30 M-6 -8h4v4h-4z M2 -8h4v4h-4z M-6 -1h4v4h-4z M2 -1h4v4h-4z M-3 6h6v7h-6z',
  };

  function renderTopologyDiagram(topic) {
    const topoSvg = querySelector('#topo');
    topoSvg.innerHTML = '';
    const canvasHeight = topic.height || 380;
    topoSvg.setAttribute('viewBox', `0 0 1000 ${canvasHeight}`);

    // 1. 背景グループ枠（LANや部署などの領域）の描画
    for (const group of topic.groups || []) {
      topoSvg.append(
        createSvgElement('rect', {
          x: group.x,
          y: group.y,
          width: group.w,
          height: group.h,
          rx: 14,
          class: 'grp',
        })
      );
      topoSvg.append(
        createSvgElement('text', { x: group.x + 12, y: group.y + 20, class: 'grp-label' }, group.label)
      );
    }

    // 2. ノード間の接続線（リンク）の描画
    for (const [nodeIdA, nodeIdB] of topic.links) {
      const nodeA = topic.nodes[nodeIdA];
      const nodeB = topic.nodes[nodeIdB];
      topoSvg.append(
        createSvgElement('line', {
          x1: nodeA.x,
          y1: nodeA.y,
          x2: nodeB.x,
          y2: nodeB.y,
          class: 'link',
        })
      );
    }

    // 3. 各ノード（機器・担当者・システム）の描画
    const currentStates = getAccumulatedNodeStates(topic, appState.currentStep);
    for (const [nodeId, node] of Object.entries(topic.nodes)) {
      const nodeGroup = createSvgElement('g', {
        class: 'node',
        'data-id': nodeId,
        transform: `translate(${node.x},${node.y})`,
      });

      const borderRadius = node.icon === 'router' || node.icon === 'nat' ? 26 : 10;
      nodeGroup.append(
        createSvgElement('rect', { x: -30, y: -26, width: 60, height: 52, rx: borderRadius, class: 'node-box' })
      );
      nodeGroup.append(
        createSvgElement('path', { d: NODE_ICONS[node.icon] || NODE_ICONS.pc, class: 'node-icon' })
      );
      nodeGroup.append(createSvgElement('text', { y: 44, class: 'node-label' }, node.label));

      if (node.sub) {
        nodeGroup.append(createSvgElement('text', { y: 60, class: 'node-sub' }, node.sub));
      }
      if (currentStates[nodeId]) {
        const stateYOffset = node.sub ? 80 : 64;
        nodeGroup.append(
          createSvgElement('text', { y: stateYOffset, class: 'node-state' }, currentStates[nodeId])
        );
      }
      topoSvg.append(nodeGroup);
    }

    // 4. パケット（移動アニメーション）用の最前面レイヤーを追加
    topoSvg.append(createSvgElement('g', { id: 'packets' }));
  }

  /* ---------- アニメーション制御 ---------- */
  function stopAnimation() {
    if (appState.activeAnimation) {
      appState.activeAnimation.cancelled = true;
    }
    appState.activeAnimation = null;
    const packetLayer = querySelector('#packets');
    if (packetLayer) packetLayer.innerHTML = '';
  }

  function sleepWithCancel(durationMs, cancelToken) {
    return new Promise((resolve) =>
      setTimeout(() => resolve(!cancelToken.cancelled), durationMs / appState.playbackSpeed)
    );
  }

  // 経路に沿ってパケット（円＋ラベル）を滑らかに移動させる
  function animatePacketMovement(topic, eventData, nodePath, cancelToken) {
    return new Promise((resolve) => {
      const packetLayer = querySelector('#packets');
      const waypoints = nodePath.map((id) => topic.nodes[id]);
      const segmentLengths = waypoints
        .slice(1)
        .map((point, idx) => Math.hypot(point.x - waypoints[idx].x, point.y - waypoints[idx].y));
      const totalDistance = segmentLengths.reduce((sum, len) => sum + len, 0) || 1;
      const animationDuration = (380 + totalDistance * 2.2) / appState.playbackSpeed;

      const packetGroup = createSvgElement('g', { class: `pkt c-${eventData.color}` });
      packetGroup.append(createSvgElement('circle', { r: 9 }));
      packetGroup.append(createSvgElement('text', { y: -15, class: 'pkt-label' }, eventData.label));
      packetGroup.style.cursor = 'pointer';
      packetGroup.onclick = () => selectEvent(eventData);
      packetLayer.append(packetGroup);

      const startTime = performance.now();
      const updateFrame = (currentTime) => {
        if (cancelToken.cancelled) {
          packetGroup.remove();
          return resolve();
        }

        let traveledDistance = Math.min(1, (currentTime - startTime) / animationDuration) * totalDistance;
        let segmentIndex = 0;
        while (segmentIndex < segmentLengths.length - 1 && traveledDistance > segmentLengths[segmentIndex]) {
          traveledDistance -= segmentLengths[segmentIndex];
          segmentIndex++;
        }

        const startPoint = waypoints[segmentIndex];
        const endPoint = waypoints[segmentIndex + 1] || startPoint;
        const progressRatio = segmentLengths[segmentIndex]
          ? Math.min(1, traveledDistance / segmentLengths[segmentIndex])
          : 1;

        const currentX = startPoint.x + (endPoint.x - startPoint.x) * progressRatio;
        const currentY = startPoint.y + (endPoint.y - startPoint.y) * progressRatio;
        packetGroup.setAttribute('transform', `translate(${currentX},${currentY})`);

        if (currentTime - startTime < animationDuration) {
          requestAnimationFrame(updateFrame);
        } else {
          flashNode(nodePath.at(-1));
          setTimeout(() => packetGroup.remove(), 900 / appState.playbackSpeed);
          resolve();
        }
      };

      requestAnimationFrame(updateFrame);
    });
  }

  // 着信ノードを光らせる（CSSアニメーション再トリガー）
  function flashNode(nodeId) {
    const nodeElement = querySelector(`#topo .node[data-id="${nodeId}"]`);
    if (!nodeElement) return;
    nodeElement.classList.remove('hit');
    void nodeElement.getBBox(); // リフロー強制によるアニメーションリセット
    nodeElement.classList.add('hit');
  }

  // ノード上での内部処理（吹き出し表示）
  async function showLocalActionBubble(topic, eventData, cancelToken) {
    const targetNode = topic.nodes[eventData.from];
    const packetLayer = querySelector('#packets');
    const bubbleGroup = createSvgElement('g', {
      class: 'bubble',
      transform: `translate(${targetNode.x},${targetNode.y - 40})`,
    });
    const textElement = createSvgElement('text', { y: 0 }, eventData.label);
    const bgRect = createSvgElement('rect', { class: 'bubble-bg' });

    bubbleGroup.append(bgRect, textElement);
    packetLayer.append(bubbleGroup);

    // テキストの描画サイズに合わせて背景の角丸矩形を自動フィット
    const bbox = textElement.getBBox();
    Object.entries({
      x: bbox.x - 8,
      y: bbox.y - 4,
      width: bbox.width + 16,
      height: bbox.height + 8,
      rx: 6,
    }).forEach(([attr, val]) => bgRect.setAttribute(attr, val));

    flashNode(eventData.from);
    await sleepWithCancel(1100, cancelToken);
    bubbleGroup.remove();
  }

  // 指定ステップの全イベントを順次・並列実行
  async function playStepAnimation(topic, stepIndex) {
    stopAnimation();
    const step = topic.steps[stepIndex];
    if (!step) return;

    const cancelToken = { cancelled: false };
    appState.activeAnimation = cancelToken;
    let runningJobs = [];

    for (const eventData of step.events) {
      // withフラグがない場合は、先行するアニメーションの完了を待つ
      if (!eventData.with) {
        await Promise.all(runningJobs);
        runningJobs = [];
        if (cancelToken.cancelled) return;
        await sleepWithCancel(120, cancelToken);
      }
      if (cancelToken.cancelled) return;

      highlightPlayingEvent(eventData);
      const job =
        eventData.kind === 'local'
          ? showLocalActionBubble(topic, eventData, cancelToken)
          : Promise.all(
              ensureArray(eventData.to).map((toNodeId) =>
                animatePacketMovement(topic, eventData, findShortestPath(topic, eventData.from, toNodeId), cancelToken)
              )
            );
      runningJobs.push(job);
    }

    await Promise.all(runningJobs);
    highlightPlayingEvent(null);

    // 通し再生（auto）が有効な場合は次のステップへ自動進行
    if (!cancelToken.cancelled && appState.isAutoPlaying) {
      await sleepWithCancel(1400, cancelToken);
      if (!cancelToken.cancelled && appState.isAutoPlaying) {
        if (appState.currentStep < topic.steps.length - 1) {
          navigateToStep(topic.id, appState.currentStep + 1);
        } else {
          stopAutoPlay();
        }
      }
    }
  }

  /* ---------- 再生中イベントのハイライト・自動再生停止 ---------- */
  function highlightPlayingEvent(eventData) {
    document
      .querySelectorAll('.seq-ev.playing, .chip.playing')
      .forEach((element) => element.classList.remove('playing'));
    if (!eventData) return;

    document
      .querySelectorAll(`[data-ev="${eventData._id}"]`)
      .forEach((element) => element.classList.add('playing'));
  }

  function stopAutoPlay() {
    appState.isAutoPlaying = false;
    const autoButton = querySelector('#btn-auto');
    if (autoButton) autoButton.textContent = '▶ 通しで再生';
  }

  /* ---------- 右上：ステップ詳細・概要・まとめパネルの描画 ---------- */
  function renderKeyValueTable(factPairs) {
    if (!factPairs || !factPairs.length) return '';
    const rowsHtml = factPairs
      .map(([label, value]) => `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd>`)
      .join('');
    return `<dl class="facts">${rowsHtml}</dl>`;
  }

  function renderDetailPanel(topic) {
    const panelElement = querySelector('#panel');
    const totalSteps = topic.steps.length;

    // 1. 初期状態（step < 0）：トピック全体の「概要」を表示
    if (appState.currentStep < 0) {
      panelElement.innerHTML = `
        <div class="eyebrow">概要</div>
        <h2>${escapeHtml(topic.overview.full)}</h2>
        <p>${escapeHtml(topic.overview.description)}</p>
        ${renderKeyValueTable(topic.overview.facts)}
        <button class="primary" id="btn-start">はじめる →</button>`;
      querySelector('#btn-start').onclick = () => navigateToStep(topic.id, 0);
      return;
    }

    // 2. 最終ステップ完了後（step >= totalSteps）：「まとめ」を表示
    if (appState.currentStep >= totalSteps) {
      const outro = topic.outro;
      const pointsHtml = outro.points
        ? `<ul class="points">${outro.points.map((point) => `<li>${escapeHtml(point)}</li>`).join('')}</ul>`
        : '';
      const nextHintHtml = outro.next ? `<p class="muted">${escapeHtml(outro.next)}</p>` : '';

      panelElement.innerHTML = `
        <div class="eyebrow">まとめ</div>
        <h2>${escapeHtml(outro.title)}</h2>
        ${formatParagraphs(outro.text)}
        ${pointsHtml}
        ${nextHintHtml}`;
      return;
    }

    // 3. 通常ステップ（0 〜 totalSteps - 1）：該当ステップの解説とイベントチップを表示
    const currentStepData = topic.steps[appState.currentStep];
    const eventChipsHtml = currentStepData.events
      .map((eventData) => {
        const iconPrefix = eventData.kind === 'local' ? '⚙ ' : '';
        return `<button class="chip c-${eventData.color}" data-ev="${eventData._id}">${iconPrefix}${escapeHtml(eventData.label)}</button>`;
      })
      .join('');

    panelElement.innerHTML = `
      <div class="eyebrow">ステップ ${appState.currentStep + 1} / ${totalSteps}</div>
      <h2>${escapeHtml(currentStepData.title)}</h2>
      <p class="lead">${escapeHtml(currentStepData.desc)}</p>
      ${formatParagraphs(currentStepData.detail)}
      ${renderKeyValueTable(currentStepData.facts)}
      <div class="chips">${eventChipsHtml}</div>`;

    panelElement.querySelectorAll('.chip').forEach((chipButton) => {
      chipButton.onclick = () => selectEvent(topic.evById[chipButton.dataset.ev]);
    });
  }

  /* ---------- 中央：再生コントロール・ステップドット描画 ---------- */
  function renderPlaybackControls(topic) {
    const totalSteps = topic.steps.length;
    const overviewDot = `<button class="dot ${appState.currentStep < 0 ? 'on' : ''}" data-i="-1" title="概要">概要</button>`;
    const stepDots = topic.steps.map((step, index) => {
      const isActive = index === appState.currentStep ? 'on' : '';
      const isDone = index < appState.currentStep ? 'done' : '';
      const badgeLabel = CIRCLED_NUMBERS[index] || index + 1;
      return `<button class="dot ${isActive} ${isDone}" data-i="${index}" title="${escapeHtml(step.title)}">${badgeLabel}</button>`;
    });
    const summaryDot = `<button class="dot ${appState.currentStep >= totalSteps ? 'on' : ''}" data-i="${totalSteps}" title="まとめ">まとめ</button>`;

    const dotsContainer = querySelector('#dots');
    dotsContainer.innerHTML = [overviewDot, ...stepDots, summaryDot].join('');
    dotsContainer.querySelectorAll('.dot').forEach((dotButton) => {
      dotButton.onclick = () => {
        stopAutoPlay();
        navigateToStep(topic.id, Number(dotButton.dataset.i));
      };
    });

    querySelector('#btn-prev').disabled = appState.currentStep < 0;
    querySelector('#btn-next').disabled = appState.currentStep >= totalSteps;
    querySelector('#btn-replay').disabled = appState.currentStep < 0 || appState.currentStep >= totalSteps;
  }

  /* ---------- 右上ヘッダー：色分け凡例の描画 ---------- */
  function renderColorLegend(topic) {
    querySelector('#legend').innerHTML = (topic.legend || [])
      .map(([colorClass, labelText]) => `<span class="lg"><i class="sw c-${colorClass}"></i>${escapeHtml(labelText)}</span>`)
      .join('');
  }

  /* ---------- 左下：シーケンス図のSVG描画 ---------- */
  function renderSequenceDiagram(topic) {
    const seqSvg = querySelector('#seq');
    seqSvg.innerHTML = '';

    const lifelineNodeIds = topic.lifelines;
    const canvasWidth = Math.max(560, Math.round(seqSvg.parentElement.clientWidth || 1000));
    const headerHeight = 46;
    const eventRowHeight = 30;
    const stepBannerHeight = 26;
    const leftMargin = 20;

    // 各ライフライン（縦線）のX座標を均等割り付けで算出
    const getColumnX = (nodeId) =>
      leftMargin + ((canvasWidth - leftMargin - 40) * (lifelineNodeIds.indexOf(nodeId) + 0.5)) / lifelineNodeIds.length;

    // 全ステップと全イベントの縦方向（Y座標）レイアウトを事前計算
    let currentY = headerHeight + 8;
    const layoutRows = [];
    topic.steps.forEach((step, stepIndex) => {
      layoutRows.push({ type: 'step', stepIndex, y: currentY });
      currentY += stepBannerHeight;

      step.events.forEach((eventData) => {
        layoutRows.push({ type: 'event', stepIndex, eventData, y: currentY });
        currentY += eventRowHeight;
      });
      currentY += 6;
    });

    const canvasHeight = currentY + 10;
    seqSvg.setAttribute('viewBox', `0 0 ${canvasWidth} ${canvasHeight}`);
    seqSvg.style.aspectRatio = `${canvasWidth} / ${canvasHeight}`;

    // 1. ライフライン（各登場人物の縦線とヘッダー見出し）を描画
    for (const nodeId of lifelineNodeIds) {
      const colX = getColumnX(nodeId);
      seqSvg.append(
        createSvgElement('line', {
          x1: colX,
          y1: headerHeight - 8,
          x2: colX,
          y2: canvasHeight - 4,
          class: 'lifeline',
        })
      );
      seqSvg.append(createSvgElement('text', { x: colX, y: 18, class: 'seq-head' }, topic.nodes[nodeId].label));
      if (topic.nodes[nodeId].sub) {
        seqSvg.append(createSvgElement('text', { x: colX, y: 34, class: 'seq-sub' }, topic.nodes[nodeId].sub));
      }
    }

    // 2. ステップ区切り帯と各イベント（矢印または内部処理ボックス）を描画
    for (const row of layoutRows) {
      const timeStateClass =
        row.stepIndex < appState.currentStep
          ? 'past'
          : row.stepIndex === appState.currentStep
            ? 'now'
            : 'future';

      // 2-A. ステップ見出し行
      if (row.type === 'step') {
        const stepGroup = createSvgElement('g', { class: `seq-step ${timeStateClass}` });
        stepGroup.append(
          createSvgElement('rect', { x: 4, y: row.y, width: canvasWidth - 8, height: stepBannerHeight - 4, rx: 4 })
        );
        const stepBadge = CIRCLED_NUMBERS[row.stepIndex] || row.stepIndex + 1;
        stepGroup.append(
          createSvgElement('text', { x: 12, y: row.y + 16 }, `${stepBadge} ${topic.steps[row.stepIndex].title}`)
        );
        stepGroup.onclick = () => {
          stopAutoPlay();
          navigateToStep(topic.id, row.stepIndex);
        };
        seqSvg.append(stepGroup);
        continue;
      }

      // 2-B. 個別イベント行
      const eventData = row.eventData;
      const isSelectedClass = appState.selectedEvent === eventData ? 'sel' : '';
      const eventGroup = createSvgElement('g', {
        class: `seq-ev ${timeStateClass} c-${eventData.color} ${isSelectedClass}`,
        'data-ev': eventData._id,
      });
      const arrowY = row.y + eventRowHeight / 2 + 4;

      // クリック判定用の透明ヒットエリア
      eventGroup.append(createSvgElement('rect', { x: 4, y: row.y, width: canvasWidth - 8, height: eventRowHeight, class: 'hit' }));

      if (eventData.kind === 'local') {
        // ノード単体での内部処理（縦長ボックス＋歯車ラベル）
        const colX = getColumnX(eventData.from);
        const isRightmostNode = lifelineNodeIds.indexOf(eventData.from) === lifelineNodeIds.length - 1;
        const labelElement = createSvgElement(
          'text',
          {
            x: isRightmostNode ? colX - 14 : colX + 14,
            y: arrowY + 4,
            class: 'seq-local',
            'text-anchor': isRightmostNode ? 'end' : 'start',
          },
          '⚙ ' + eventData.label
        );
        eventGroup.append(
          createSvgElement('rect', { x: colX - 6, y: arrowY - 9, width: 12, height: 18, rx: 3, class: 'seq-box' }),
          labelElement
        );
      } else {
        // ノード間の通信・移動（矢印ライン＋三角形の矢頭＋中央ラベル）
        const startX = getColumnX(eventData.from);
        const targetNodeIds = ensureArray(eventData.to);

        for (const targetId of targetNodeIds) {
          const endX = getColumnX(targetId);
          const arrowDirection = Math.sign(endX - startX) || 1;
          const lineClass = 'arrow' + (Array.isArray(eventData.to) ? ' multi' : '');

          eventGroup.append(
            createSvgElement('line', {
              x1: startX,
              y1: arrowY,
              x2: endX - arrowDirection * 6,
              y2: arrowY,
              class: lineClass,
            })
          );
          eventGroup.append(
            createSvgElement('path', {
              d: `M${endX} ${arrowY} l${-arrowDirection * 9} -5 v10 z`,
              class: 'head',
            })
          );
        }

        const allXCoords = targetNodeIds.map(getColumnX).concat(startX);
        const centerX = (Math.min(...allXCoords) + Math.max(...allXCoords)) / 2;
        eventGroup.append(createSvgElement('text', { x: centerX, y: arrowY - 6, class: 'seq-label' }, eventData.label));
      }
      eventGroup.onclick = () => {
        if (row.stepIndex !== appState.currentStep) {
          stopAutoPlay();
          appState.pendingSelectedEvent = eventData;
          navigateToStep(topic.id, row.stepIndex);
        } else {
          selectEvent(eventData);
        }
      };
      seqSvg.append(eventGroup);
    }
  }

  /* ---------- 右下：詳細インスペクター（イベント・パケット中身）の描画 ---------- */
  function selectEvent(eventData) {
    appState.selectedEvent = eventData;
    document
      .querySelectorAll('.seq-ev.sel, .chip.sel')
      .forEach((element) => element.classList.remove('sel'));

    if (eventData) {
      document
        .querySelectorAll(`[data-ev="${eventData._id}"]`)
        .forEach((element) => element.classList.add('sel'));
    }
    renderDetailInspector();
  }

  function renderDetailInspector() {
    const inspectorElement = querySelector('#inspector');
    const eventData = appState.selectedEvent;

    if (!eventData) {
      inspectorElement.innerHTML =
        '<p class="muted">シーケンス図の矢印やステップのボタンを押すと、そのパケットの中身をここに表示します。</p>';
      return;
    }

    const topic = appState.currentTopic;
    const formatNodeNames = (nodeIds) =>
      ensureArray(nodeIds)
        .map((id) => topic.nodes[id].label)
        .join(', ');

    // 1. ノード内部処理（local）の場合の簡易表示
    if (eventData.kind === 'local') {
      inspectorElement.innerHTML = `
        <div class="ins-head"><span class="sw c-${eventData.color}"></span><b>${escapeHtml(eventData.label)}</b></div>
        <div class="ins-route">${escapeHtml(formatNodeNames(eventData.from))} の中での処理 (パケットは流れません)</div>
        ${formatParagraphs(eventData.text)}`;
      return;
    }

    // 2. 構造化データ（packet）を持たない汎用イベントの場合のフォールバック表示
    const packetData = eventData.packet;
    if (!packetData) {
      inspectorElement.innerHTML = `
        <div class="ins-head"><b>${escapeHtml(eventData.label)}</b></div>
        <p>${escapeHtml(eventData.text || '')}</p>`;
      return;
    }

    // 3. 階層構造＋バイト列データを持つイベントの詳細表示
    const wireBytesList = [];
    const decodedBytesList = [];
    const areAllLayersBasic = packetData.layers.every((layer) => layer.meta.basic);

    const layersHtml = packetData.layers
      .map((protocolLayer, layerIndex) => {
        const targetByteList = protocolLayer.decoded ? decodedBytesList : wireBytesList;

        const fieldRowsHtml = protocolLayer.fields
          .map((fieldItem, fieldIndex) => {
            const startOffset = targetByteList.length;
            fieldItem.bytes.forEach((byteVal) =>
              targetByteList.push({ b: byteVal, li: layerIndex, fi: fieldIndex, dec: protocolLayer.decoded })
            );

            const fieldKey = `${layerIndex}:${fieldIndex}`;
            const indentPx = 8 + fieldItem.depth * 14;
            const rangeText = fieldItem.bytes.length
              ? `${startOffset}–${startOffset + fieldItem.bytes.length - 1}`
              : '';
            const descIndicator = fieldItem.desc ? '<i class="has-desc"></i>' : '';

            const mainRow = `
              <tr data-f="${fieldKey}" title="${escapeHtml(fieldItem.desc || '')}">
                <td class="fn" style="padding-left:${indentPx}px">${escapeHtml(fieldItem.name.trim())}${descIndicator}</td>
                <td class="fv">${escapeHtml(fieldItem.value)}</td>
                <td class="fo">${rangeText}</td>
              </tr>`;

            const descRow = fieldItem.desc
              ? `<tr class="desc-row" data-f="${fieldKey}"><td colspan="3" style="padding-left:${indentPx}px">${escapeHtml(fieldItem.desc)}</td></tr>`
              : '';

            return mainRow + descRow;
          })
          .join('');

        const layerByteSize = protocolLayer.fields.reduce((sum, field) => sum + field.bytes.length, 0);
        const isOpenAttr = protocolLayer.meta.basic && !protocolLayer.decoded && !areAllLayersBasic ? '' : ' open';
        const decodedIcon = protocolLayer.decoded ? '🔓 ' : '';

        return `
          <details class="layer L${layerIndex % 6}"${isOpenAttr}>
            <summary><span class="lname">${decodedIcon}${escapeHtml(protocolLayer.name)}</span><span class="lsize">${layerByteSize} バイト</span></summary>
            ${protocolLayer.note ? `<p class="lnote">${escapeHtml(protocolLayer.note)}</p>` : ''}
            <table class="fields">${fieldRowsHtml}</table>
          </details>`;
      })
      .join('');

    const totalWireBytes = wireBytesList.length;

    // 16進ダンプおよびASCII表示のHTML生成ヘルパー
    const renderHexDumpHtml = (byteEntries) => {
      let html = '';
      for (let offset = 0; offset < byteEntries.length; offset += 16) {
        const chunk = byteEntries.slice(offset, offset + 16);
        const offsetHex = offset.toString(16).padStart(4, '0');
        const hexBytesHtml = chunk
          .map(
            (entry) =>
              `<span class="L${entry.li % 6}" data-f="${entry.li}:${entry.fi}">${entry.b.toString(16).padStart(2, '0')}</span>`
          )
          .join('');
        const asciiHtml = chunk
          .map((entry) => {
            const char = entry.b >= 32 && entry.b < 127 ? escapeHtml(String.fromCharCode(entry.b)) : '·';
            return `<span data-f="${entry.li}:${entry.fi}">${char}</span>`;
          })
          .join('');

        html += `<div class="hx-row"><span class="hx-off">${offsetHex}</span><span class="hx-bytes">${hexBytesHtml}</span><span class="hx-asc">${asciiHtml}</span></div>`;
      }
      return html;
    };

    const decodedSectionHtml = decodedBytesList.length
      ? `<div class="hx-title">🔓 復号・デコードした中身</div>${renderHexDumpHtml(decodedBytesList)}`
      : '';

    inspectorElement.innerHTML = `
      <div class="ins-head"><span class="sw c-${eventData.color}"></span><b>${escapeHtml(packetData.summary)}</b></div>
      <div class="ins-route">${escapeHtml(formatNodeNames(eventData.from))} → ${escapeHtml(formatNodeNames(eventData.to))} ・ 回線上 ${totalWireBytes} バイト</div>
      ${packetData.note ? `<p class="ins-note">${escapeHtml(packetData.note)}</p>` : ''}
      <div class="ins-layers">${layersHtml}</div>
      <div class="hexdump">
        <div class="hx-title">回線上のバイト列 (16進)</div>
        ${renderHexDumpHtml(wireBytesList)}
        ${decodedSectionHtml}
      </div>`;

    // フィールド行と16進バイト列の双方向ハイライト・クリック連動
    inspectorElement.querySelectorAll('[data-f]').forEach((element) => {
      element.onmouseenter = () =>
        inspectorElement
          .querySelectorAll(`[data-f="${element.dataset.f}"]`)
          .forEach((target) => target.classList.add('hl'));

      element.onmouseleave = () =>
        inspectorElement.querySelectorAll('.hl').forEach((target) => target.classList.remove('hl'));

      element.onclick = () => {
        const targetRow = inspectorElement.querySelector(`tr[data-f="${element.dataset.f}"]`);
        if (targetRow && element.tagName === 'SPAN') {
          targetRow.closest('details').open = true;
          targetRow.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        }
      };
    });
  }

  /* ---------- 全体描画統括・初期化処理 ---------- */
  // 各ステップ内の全イベントに一意のID（_id）と逆引きマップを事前付与
  function assignEventIds(topic) {
    if (topic.evById) return;
    topic.evById = {};
    let counter = 0;
    topic.steps.forEach((step) =>
      step.events.forEach((eventData) => {
        eventData._id = `${topic.id}-${counter++}`;
        topic.evById[eventData._id] = eventData;
      })
    );
  }

  function renderAll() {
    const { topic, step } = parseUrlHash();
    const isTopicChanged = topic !== appState.currentTopic;
    appState.currentTopic = topic;
    appState.currentStep = step;

    assignEventIds(topic);
    stopAnimation();

    document.title = `${topic.name} — ProtoViz`;
    renderNavigation();
    querySelector('#p-name').textContent = topic.name;
    querySelector('#p-title').textContent = topic.title;
    querySelector('#p-layer').textContent = topic.layerLabel;

    renderColorLegend(topic);
    renderTopologyDiagram(topic);
    renderDetailPanel(topic);
    renderPlaybackControls(topic);
    renderSequenceDiagram(topic);

    const currentStepData = topic.steps[step];
    const defaultEvent =
      appState.pendingSelectedEvent ||
      (currentStepData
        ? currentStepData.events.find((ev) => ev.kind === 'pkt') || currentStepData.events[0]
        : isTopicChanged
          ? null
          : appState.selectedEvent);

    appState.pendingSelectedEvent = null;
    selectEvent(
      currentStepData && defaultEvent && currentStepData.events.includes(defaultEvent)
        ? defaultEvent
        : currentStepData
          ? currentStepData.events[0]
          : null
    );

    if (currentStepData) {
      playStepAnimation(topic, step);
      const currentSeqStep = querySelector('#seq .seq-step.now');
      if (currentSeqStep && appState.isAutoPlaying) {
        currentSeqStep.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      }
    }
  }

  function initializeApp() {
    querySelector('#btn-prev').onclick = () => {
      stopAutoPlay();
      navigateToStep(appState.currentTopic.id, appState.currentStep - 1);
    };
    querySelector('#btn-next').onclick = () => {
      stopAutoPlay();
      navigateToStep(appState.currentTopic.id, appState.currentStep + 1);
    };
    querySelector('#btn-replay').onclick = () =>
      playStepAnimation(appState.currentTopic, appState.currentStep);

    querySelector('#btn-auto').onclick = () => {
      if (appState.isAutoPlaying) return stopAutoPlay();
      appState.isAutoPlaying = true;
      querySelector('#btn-auto').textContent = '■ 停止';

      const targetStep =
        appState.currentStep >= 0 && appState.currentStep < appState.currentTopic.steps.length
          ? appState.currentStep
          : 0;
      navigateToStep(appState.currentTopic.id, targetStep);
      if (appState.currentStep >= 0) {
        playStepAnimation(appState.currentTopic, appState.currentStep);
      }
    };

    querySelector('#speed').onchange = (event) => {
      appState.playbackSpeed = Number(event.target.value);
    };
    querySelector('#btn-menu').onclick = () => document.body.classList.toggle('nav-open');
    querySelector('#btn-theme').onclick = () => {
      const nextIsDark = document.documentElement.dataset.theme !== 'dark';
      document.documentElement.dataset.theme = nextIsDark ? 'dark' : 'light';
      try {
        localStorage.setItem('protoviz:theme', nextIsDark ? 'dark' : 'light');
      } catch (error) {
        /* サンドボックス環境等で保存できなくても無視 */
      }
    };
    // キーボードショートカット（左右矢印でステップ移動、スペースで再再生）
    document.addEventListener('keydown', (event) => {
      if (event.target.closest('input,select,textarea')) return;
      if (event.key === 'ArrowRight' && appState.currentStep < appState.currentTopic.steps.length) {
        stopAutoPlay();
        navigateToStep(appState.currentTopic.id, appState.currentStep + 1);
      }
      if (event.key === 'ArrowLeft' && appState.currentStep >= 0) {
        stopAutoPlay();
        navigateToStep(appState.currentTopic.id, appState.currentStep - 1);
      }
      if (event.key === ' ' && appState.currentStep >= 0) {
        event.preventDefault();
        playStepAnimation(appState.currentTopic, appState.currentStep);
      }
    });
    renderAll();
  }

  // ウィンドウリサイズ時にシーケンス図の横幅を再計算して再描画
  let resizeTimerId;
  window.addEventListener('resize', () => {
    clearTimeout(resizeTimerId);
    resizeTimerId = setTimeout(() => {
      if (appState.currentTopic) renderSequenceDiagram(appState.currentTopic);
    }, 150);
  });
  document.addEventListener('DOMContentLoaded', initializeApp);
})();
